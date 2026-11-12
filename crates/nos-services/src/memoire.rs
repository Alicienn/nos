//! Mémoire de service (FASTMAP) : ce que chaque instance a écrit chez les équipements, pour le défaire
//! exactement (contrat de WP302, corps de WP315).
//!
//! La mémoire note, pour chaque nœud de config d'équipement touché par une instance : s'il existait
//! avant la première instance, sa valeur d'origine, son compteur de références et ses pointeurs
//! arrière. Règles complètes : proposition §4. Tout est déterministe (`BTreeMap` partout).

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use nos_data::arbre::{ArbreDonnees, Position, VueNoeud};
use nos_data::chemin::CheminDonnees;
use nos_data::diff::Difference;
use nos_data::valeur::Valeur;
use nos_store::moteur::NumeroCommit;
use nos_txn::suivi::IdTransaction;

use crate::cycle::PlanService;
use crate::erreurs::ErreurService;
use crate::template::OperationTemplate;
use crate::template::evaluation::{Effets, PositionInsertion};

/// Config de chaque équipement concerné, par nom d'équipement (ordre alphabétique).
pub type EtatEquipements = BTreeMap<String, ArbreDonnees>;

/// Identifiant d'une instance de service : le texte canonique de son chemin, par exemple
/// `/l3vpn:vpn[name='v1']`. `Ord` = ordre des octets du texte (c'est l'ordre d'évaluation de FASTMAP).
///
/// ```
/// use nos_services::memoire::IdInstance;
/// use nos_data::chemin::CheminDonnees;
///
/// # fn exemple() -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let chemin = CheminDonnees::analyser("/l3vpn:vpn[name='v1']")?;
/// let id = IdInstance::depuis_chemin(&chemin);
/// assert_eq!(id.texte(), "/l3vpn:vpn[name='v1']");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdInstance(String);

impl IdInstance {
    /// Identifiant du chemin donné (son `Display`). Fonction écrite.
    pub fn depuis_chemin(chemin: &CheminDonnees) -> IdInstance {
        IdInstance(chemin.to_string())
    }

    /// Le texte canonique. Fonction écrite.
    ///
    /// ```
    /// # fn exemple(id: &nos_services::memoire::IdInstance) {
    /// assert!(id.texte().starts_with('/'));
    /// # }
    /// ```
    pub fn texte(&self) -> &str {
        &self.0
    }

    /// Relit le chemin. Erreur : `Donnees` si le texte n'est pas un chemin (identifiant fabriqué à
    /// la main).
    ///
    /// ```no_run
    /// # fn exemple(id: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _chemin = id.chemin()?;
    /// # Ok(()) }
    /// ```
    pub fn chemin(&self) -> Result<CheminDonnees, ErreurService> {
        CheminDonnees::analyser(&self.0).map_err(donnees)
    }
}

fn donnees(e: nos_data::erreurs::ErreurDonnees) -> ErreurService {
    ErreurService::Donnees(Box::new(e))
}
fn corrompue(raison: &str) -> ErreurService {
    ErreurService::MemoireCorrompue {
        raison: raison.to_owned(),
    }
}

fn differences(
    avant: &EtatEquipements,
    apres: &EtatEquipements,
) -> Result<ModificationsNettes, ErreurService> {
    let mut resultat = BTreeMap::new();
    for (nom, a) in avant {
        if let Some(b) = apres.get(nom) {
            let d = nos_data::diff::diff(a, b).map_err(donnees)?;
            if !d.est_vide() {
                resultat.insert(nom.clone(), d);
            }
        }
    }
    Ok(ModificationsNettes::nouvelle(resultat))
}

fn appliquer_effet(
    arbre: &mut ArbreDonnees,
    effet: &crate::template::evaluation::EffetEquipement,
) -> Result<(), ErreurService> {
    let existe = arbre.obtenir(&effet.chemin).is_some();
    if effet.operation == OperationTemplate::SansCreation && !existe {
        return Ok(());
    }
    if matches!(
        effet.operation,
        OperationTemplate::Suppression | OperationTemplate::Remplacement
    ) && existe
    {
        arbre.supprimer(&effet.chemin).map_err(donnees)?;
    }
    if effet.operation == OperationTemplate::Suppression {
        return Ok(());
    }
    if let Some(valeur) = &effet.valeur {
        arbre
            .definir_feuille(&effet.chemin, valeur.clone())
            .map_err(donnees)?;
    } else if arbre.obtenir(&effet.chemin).is_none() {
        arbre.creer(&effet.chemin).map_err(donnees)?;
    }
    if let Some(position) = &effet.insertion {
        placer(arbre, &effet.chemin, position).map_err(donnees)?;
    }
    Ok(())
}

fn placer(
    arbre: &mut ArbreDonnees,
    chemin: &CheminDonnees,
    p: &PositionInsertion,
) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    let position = match p {
        PositionInsertion::Premier => Position::Premier,
        PositionInsertion::Dernier => Position::Dernier,
        PositionInsertion::Avant(e) => Position::Avant(e.predicat.clone()),
        PositionInsertion::Apres(e) => Position::Apres(e.predicat.clone()),
    };
    arbre.placer(chemin, position)
}

fn reference_position_presente(
    arbre: &ArbreDonnees,
    chemin: &CheminDonnees,
    position: &PositionInsertion,
) -> bool {
    let etape = match position {
        PositionInsertion::Avant(etape) | PositionInsertion::Apres(etape) => etape,
        PositionInsertion::Premier | PositionInsertion::Dernier => return true,
    };
    let mut etapes = chemin
        .parent()
        .map_or_else(Vec::new, |parent| parent.etapes().to_vec());
    etapes.push(etape.clone());
    arbre
        .obtenir(&CheminDonnees::depuis_etapes(etapes))
        .is_some()
}

fn position_noeud(arbre: &ArbreDonnees, chemin: &CheminDonnees) -> Option<PositionInsertion> {
    arbre.obtenir(chemin)?;
    if !chemin
        .resoudre(arbre.schema())
        .ok()?
        .1
        .ordonne_par_utilisateur()
    {
        return None;
    }
    let parent = chemin.parent()?;
    let etape = chemin.derniere_etape()?;
    let freres: Vec<_> = enfants_du_parent(arbre, Some(&parent))
        .into_iter()
        .filter(|c| {
            c.derniere_etape()
                .is_some_and(|e| e.module == etape.module && e.nom == etape.nom)
        })
        .map(|c| c.derniere_etape().cloned())
        .collect();
    let i = freres.iter().position(|e| e.as_ref() == Some(etape))?;
    if i + 1 < freres.len() {
        Some(PositionInsertion::Avant(freres[i + 1].clone()?))
    } else if i > 0 {
        Some(PositionInsertion::Apres(freres[i - 1].clone()?))
    } else {
        Some(PositionInsertion::Premier)
    }
}

fn enfants_du_parent(arbre: &ArbreDonnees, parent: Option<&CheminDonnees>) -> Vec<CheminDonnees> {
    match parent.filter(|chemin| chemin.profondeur() > 0) {
        Some(chemin) => arbre
            .obtenir(chemin)
            .map(|vue| {
                vue.enfants()
                    .into_iter()
                    .map(|enfant| enfant.chemin())
                    .collect()
            })
            .unwrap_or_default(),
        None => arbre
            .racines()
            .into_iter()
            .map(|racine| racine.chemin())
            .collect(),
    }
}

fn position_dans_ordre(
    ordre: &[CheminDonnees],
    chemin: &CheminDonnees,
) -> Option<PositionInsertion> {
    let index = ordre.iter().position(|c| c == chemin)?;
    if index == 0 {
        Some(PositionInsertion::Premier)
    } else {
        Some(PositionInsertion::Apres(
            ordre[index - 1].derniere_etape()?.clone(),
        ))
    }
}

type CleNoeud = (String, CheminDonnees);
type CleListe = (String, Option<CheminDonnees>, Option<String>, String);

const PARTITIONS_PAR_PAGE_MEMOIRE: usize = 64;
const NOMBRE_PAGES_MEMOIRE: usize = 64;
const NOMBRE_PARTITIONS_MEMOIRE: usize = PARTITIONS_PAR_PAGE_MEMOIRE * NOMBRE_PAGES_MEMOIRE;
type PageTable<K, V> = Vec<Arc<BTreeMap<K, V>>>;
type PagesTable<K, V> = Arc<Vec<Arc<PageTable<K, V>>>>;
type PageEnsemble<K> = Vec<Arc<BTreeSet<K>>>;
type PagesEnsemble<K> = Arc<Vec<Arc<PageEnsemble<K>>>>;

/// Table persistante partitionnée : un fork ne partage que les racines, une écriture ne copie
/// qu'un petit tableau fixe de racines et la partition concernée.
struct TablePartagee<K, V>(PagesTable<K, V>, usize);

impl<K, V> Clone for TablePartagee<K, V> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0), self.1)
    }
}

impl<K: Ord + Hash, V> TablePartagee<K, V> {
    fn nouvelle() -> Self {
        let vide = Arc::new(BTreeMap::new());
        let page_vide = Arc::new(vec![vide; PARTITIONS_PAR_PAGE_MEMOIRE]);
        Self(Arc::new(vec![page_vide; NOMBRE_PAGES_MEMOIRE]), 0)
    }

    fn partition(cle: &K) -> usize {
        let mut hachage = DefaultHasher::new();
        cle.hash(&mut hachage);
        hachage.finish() as usize % NOMBRE_PARTITIONS_MEMOIRE
    }

    fn get(&self, cle: &K) -> Option<&V> {
        let partition = Self::partition(cle);
        self.0[partition / PARTITIONS_PAR_PAGE_MEMOIRE][partition % PARTITIONS_PAR_PAGE_MEMOIRE]
            .get(cle)
    }

    fn contains_key(&self, cle: &K) -> bool {
        self.get(cle).is_some()
    }

    fn len(&self) -> usize {
        self.1
    }

    fn insert(&mut self, cle: K, valeur: V) -> Option<V>
    where
        K: Clone,
        V: Clone,
    {
        let partition = Self::partition(&cle);
        let page = partition / PARTITIONS_PAR_PAGE_MEMOIRE;
        let slot = partition % PARTITIONS_PAR_PAGE_MEMOIRE;
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[page]);
        let ancien = Arc::make_mut(&mut shards[slot]).insert(cle, valeur);
        if ancien.is_none() {
            self.1 += 1;
        }
        ancien
    }

    fn get_mut_or_insert_with(&mut self, cle: K, valeur: impl FnOnce() -> V) -> &mut V
    where
        K: Clone,
        V: Clone,
    {
        let partition = Self::partition(&cle);
        let page = partition / PARTITIONS_PAR_PAGE_MEMOIRE;
        let slot = partition % PARTITIONS_PAR_PAGE_MEMOIRE;
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[page]);
        let existed = shards[slot].contains_key(&cle);
        let entree = Arc::make_mut(&mut shards[slot])
            .entry(cle)
            .or_insert_with(valeur);
        if !existed {
            self.1 += 1;
        }
        entree
    }

    fn get_mut(&mut self, cle: &K) -> Option<&mut V>
    where
        K: Clone,
        V: Clone,
    {
        let partition = Self::partition(cle);
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[partition / PARTITIONS_PAR_PAGE_MEMOIRE]);
        Arc::make_mut(&mut shards[partition % PARTITIONS_PAR_PAGE_MEMOIRE]).get_mut(cle)
    }

    fn remove(&mut self, cle: &K) -> Option<V>
    where
        K: Clone,
        V: Clone,
    {
        let partition = Self::partition(cle);
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[partition / PARTITIONS_PAR_PAGE_MEMOIRE]);
        let ancien =
            Arc::make_mut(&mut shards[partition % PARTITIONS_PAR_PAGE_MEMOIRE]).remove(cle);
        if ancien.is_some() {
            self.1 -= 1;
        }
        ancien
    }

    fn iter(&self) -> std::vec::IntoIter<(&K, &V)> {
        self.0
            .iter()
            .flat_map(|page| page.iter())
            .flat_map(|partition| partition.iter())
            .collect::<Vec<_>>()
            .into_iter()
    }

    fn iter_ordonnee(&self) -> std::vec::IntoIter<(&K, &V)> {
        let mut entrees = self.iter().collect::<Vec<_>>();
        entrees.sort_by(|a, b| a.0.cmp(b.0));
        entrees.into_iter()
    }

    fn keys(&self) -> std::vec::IntoIter<&K> {
        self.iter_ordonnee()
            .map(|(cle, _)| cle)
            .collect::<Vec<_>>()
            .into_iter()
    }
}

impl<K: Ord + Hash, V: PartialEq> PartialEq for TablePartagee<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.iter_ordonnee().eq(other.iter_ordonnee())
    }
}

impl<K: Ord + Hash, V: Eq> Eq for TablePartagee<K, V> {}

/// Ensemble persistant des instances d'un index, partitionné par identifiant.
struct EnsemblePartage<K>(PagesEnsemble<K>, usize, Arc<BTreeSet<usize>>, Option<K>);

impl<K: Clone> Clone for EnsemblePartage<K> {
    fn clone(&self) -> Self {
        Self(
            Arc::clone(&self.0),
            self.1,
            Arc::clone(&self.2),
            self.3.clone(),
        )
    }
}

impl<K: Ord + Hash> EnsemblePartage<K> {
    fn nouveau() -> Self {
        let vide = Arc::new(BTreeSet::new());
        let page_vide = Arc::new(vec![vide; PARTITIONS_PAR_PAGE_MEMOIRE]);
        Self(
            Arc::new(vec![page_vide; NOMBRE_PAGES_MEMOIRE]),
            0,
            Arc::new(BTreeSet::new()),
            None,
        )
    }

    fn depuis_ensemble(elements: BTreeSet<K>) -> Self
    where
        K: Clone,
    {
        let mut resultat = Self::nouveau();
        for element in elements {
            resultat.insert(element);
        }
        resultat
    }

    fn partition(cle: &K) -> usize {
        let mut hachage = DefaultHasher::new();
        cle.hash(&mut hachage);
        hachage.finish() as usize % NOMBRE_PARTITIONS_MEMOIRE
    }

    fn insert(&mut self, cle: K)
    where
        K: Clone,
    {
        let devient_premiere = self.3.as_ref().is_none_or(|premiere| &cle < premiere);
        let nouvelle_premiere = devient_premiere.then(|| cle.clone());
        let partition = Self::partition(&cle);
        let page = partition / PARTITIONS_PAR_PAGE_MEMOIRE;
        let slot = partition % PARTITIONS_PAR_PAGE_MEMOIRE;
        let pages = Arc::make_mut(&mut self.0);
        let shards = Arc::make_mut(&mut pages[page]);
        let partition_vide = shards[slot].is_empty();
        if Arc::make_mut(&mut shards[slot]).insert(cle) {
            self.1 += 1;
            if partition_vide {
                Arc::make_mut(&mut self.2).insert(partition);
            }
            if devient_premiere {
                self.3 = nouvelle_premiere;
            }
        }
    }

    fn remove(&mut self, cle: &K) -> bool
    where
        K: Clone,
    {
        let partition = Self::partition(cle);
        let page = partition / PARTITIONS_PAR_PAGE_MEMOIRE;
        let slot = partition % PARTITIONS_PAR_PAGE_MEMOIRE;
        let removed = {
            let pages = Arc::make_mut(&mut self.0);
            let shards = Arc::make_mut(&mut pages[page]);
            Arc::make_mut(&mut shards[slot]).remove(cle)
        };
        if removed {
            self.1 -= 1;
            if self.0[page][slot].is_empty() {
                Arc::make_mut(&mut self.2).remove(&partition);
            }
            if self.3.as_ref() == Some(cle) {
                self.3 = self
                    .2
                    .iter()
                    .filter_map(|partition| {
                        let page = *partition / PARTITIONS_PAR_PAGE_MEMOIRE;
                        let slot = *partition % PARTITIONS_PAR_PAGE_MEMOIRE;
                        self.0[page][slot].first()
                    })
                    .min()
                    .cloned();
            }
        }
        removed
    }

    fn iter(&self) -> impl Iterator<Item = &K> {
        self.2.iter().flat_map(|partition| {
            let page = *partition / PARTITIONS_PAR_PAGE_MEMOIRE;
            let slot = *partition % PARTITIONS_PAR_PAGE_MEMOIRE;
            self.0[page][slot].iter()
        })
    }

    fn iter_ordonnee(&self) -> std::vec::IntoIter<&K> {
        let mut elements = self.iter().collect::<Vec<_>>();
        elements.sort();
        elements.into_iter()
    }

    fn premier(&self) -> Option<&K> {
        self.3.as_ref()
    }

    fn is_empty(&self) -> bool {
        self.1 == 0
    }

    fn len(&self) -> usize {
        self.1
    }
}

fn cle_liste(equipement: &str, chemin: &CheminDonnees) -> Option<CleListe> {
    let etape = chemin.derniere_etape()?;
    Some((
        equipement.to_owned(),
        chemin.parent(),
        etape.module.clone(),
        etape.nom.clone(),
    ))
}

fn sauver_sous_arbre(arbre: &ArbreDonnees, chemin: &CheminDonnees) -> Option<Vec<NoeudSauve>> {
    let vue = arbre.obtenir(chemin)?;
    let mut resultat = vec![NoeudSauve {
        chemin: chemin.clone(),
        valeur: vue.valeur().cloned(),
    }];
    fn ajouter(vue: VueNoeud<'_>, resultat: &mut Vec<NoeudSauve>) {
        for enfant in vue.enfants() {
            resultat.push(NoeudSauve {
                chemin: enfant.chemin(),
                valeur: enfant.valeur().cloned(),
            });
            ajouter(enfant, resultat);
        }
    }
    ajouter(vue, &mut resultat);
    Some(resultat)
}

fn infos_noeuds_cibles(
    arbre: &ArbreDonnees,
    chemin: &CheminDonnees,
) -> BTreeMap<CheminDonnees, (Option<Valeur>, bool)> {
    fn ajouter(vue: VueNoeud<'_>, resultat: &mut BTreeMap<CheminDonnees, (Option<Valeur>, bool)>) {
        let chemin = vue.chemin();
        let suivable = !matches!(
            vue.schema().genre(),
            nos_yang::schema::GenreNoeud::Conteneur { presence: false }
        ) && !vue.schema().est_cle();
        resultat.insert(chemin, (vue.valeur().cloned(), suivable));
        for enfant in vue.enfants() {
            ajouter(enfant, resultat);
        }
    }

    let mut resultat = BTreeMap::new();
    for profondeur in 1..=chemin.profondeur() {
        let prefixe = CheminDonnees::depuis_etapes(chemin.etapes()[..profondeur].to_vec());
        if profondeur < chemin.profondeur()
            && let Some(vue) = arbre.obtenir(&prefixe)
        {
            let suivable = !matches!(
                vue.schema().genre(),
                nos_yang::schema::GenreNoeud::Conteneur { presence: false }
            ) && !vue.schema().est_cle();
            resultat.insert(prefixe, (vue.valeur().cloned(), suivable));
        }
    }
    if let Some(vue) = arbre.obtenir(chemin) {
        ajouter(vue, &mut resultat);
    }
    resultat
}

fn restaurer_sous_arbre(
    arbre: &mut ArbreDonnees,
    noeuds: &[NoeudSauve],
) -> Result<(), ErreurService> {
    for noeud in noeuds {
        if arbre.obtenir(&noeud.chemin).is_some() {
            continue;
        }
        if let Some(valeur) = &noeud.valeur {
            arbre
                .definir_feuille(&noeud.chemin, valeur.clone())
                .map_err(donnees)?;
        } else {
            arbre.creer(&noeud.chemin).map_err(donnees)?;
        }
    }
    Ok(())
}

fn serialiser(map: &BTreeMap<IdInstance, Vec<EntreeMemoire>>, magic: &[u8; 4]) -> Vec<u8> {
    let mut w = Ecrivain(Vec::new());
    w.0.extend_from_slice(magic);
    w.0.extend_from_slice(&1u16.to_be_bytes());
    w.u32(map.len() as u32);
    for (id, entries) in map {
        w.chaine(id.texte());
        w.u32(entries.len() as u32);
        for e in entries {
            w.chaine(&e.equipement);
            w.chaine(&e.chemin.to_string());
            w.u8(e.operation as u8);
            w.valeur(e.valeur.as_ref());
            w.valeur(e.origine.as_ref());
            w.u8(u8::from(e.preexistant)
                | (u8::from(e.ecrit_valeur) << 1)
                | (u8::from(e.insertion_explicite) << 2));
            w.position(e.position.as_ref());
            w.position(e.origine_liste.as_ref());
            w.u32(e.ordre_freres_origine.len() as u32);
            for chemin in &e.ordre_freres_origine {
                w.chaine(&chemin.to_string());
            }
            if let Some(noeuds) = &e.supprime {
                w.u8(1);
                w.u32(noeuds.len() as u32);
                for noeud in noeuds {
                    w.chaine(&noeud.chemin.to_string());
                    w.valeur(noeud.valeur.as_ref());
                }
            } else {
                w.u8(0);
            }
        }
    }
    w.0
}

struct Ecrivain(Vec<u8>);
impl Ecrivain {
    fn u8(&mut self, v: u8) {
        self.0.push(v)
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes())
    }
    fn chaine(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes())
    }
    fn position(&mut self, p: Option<&PositionInsertion>) {
        match p {
            None => self.u8(0),
            Some(PositionInsertion::Premier) => self.u8(1),
            Some(PositionInsertion::Dernier) => self.u8(2),
            Some(PositionInsertion::Avant(e)) => {
                self.u8(3);
                self.chaine(&CheminDonnees::depuis_etapes(vec![e.clone()]).to_string())
            }
            Some(PositionInsertion::Apres(e)) => {
                self.u8(4);
                self.chaine(&CheminDonnees::depuis_etapes(vec![e.clone()]).to_string())
            }
        }
    }
    fn valeur(&mut self, v: Option<&Valeur>) {
        let Some(v) = v else {
            self.u8(0);
            return;
        };
        let (tag, s) = match v {
            Valeur::Int8(x) => (1, x.to_string()),
            Valeur::Int16(x) => (2, x.to_string()),
            Valeur::Int32(x) => (3, x.to_string()),
            Valeur::Int64(x) => (4, x.to_string()),
            Valeur::Uint8(x) => (5, x.to_string()),
            Valeur::Uint16(x) => (6, x.to_string()),
            Valeur::Uint32(x) => (7, x.to_string()),
            Valeur::Uint64(x) => (8, x.to_string()),
            Valeur::Decimal64 { mantisse, chiffres } => (9, format!("{mantisse}:{chiffres}")),
            Valeur::Chaine(x) => (10, x.clone()),
            Valeur::Booleen(x) => (11, x.to_string()),
            Valeur::Enumeration(x) => (12, x.clone()),
            Valeur::Bits(x) => (13, x.join("\0")),
            Valeur::Binaire(x) => (14, x.iter().map(|b| format!("{b:02x}")).collect()),
            Valeur::Identityref(x) => (15, x.to_string()),
            Valeur::Vide => (16, String::new()),
            Valeur::InstanceIdentifier(x) => (17, x.to_string()),
        };
        self.u8(tag);
        self.chaine(&s)
    }
}

fn deserialiser(
    bytes: &[u8],
    magic: &[u8; 4],
) -> Result<BTreeMap<IdInstance, Vec<EntreeMemoire>>, ErreurService> {
    let mut r = Lecteur { b: bytes, p: 0 };
    if r.take(4)? != magic {
        return Err(corrompue("en-tête absent ou incorrect"));
    }
    let version = u16::from_be_bytes(
        r.take(2)?
            .try_into()
            .map_err(|_| corrompue("version tronquée"))?,
    );
    if version != 1 {
        return Err(corrompue(&format!("version {version} inconnue")));
    }
    let n = r.compteur_borne()?;
    let mut instances = BTreeMap::new();
    for _ in 0..n {
        let id = IdInstance(r.chaine()?);
        let count = r.compteur_borne()?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let equipement = r.chaine()?;
            let chemin =
                CheminDonnees::analyser(&r.chaine()?).map_err(|_| corrompue("chemin invalide"))?;
            let operation = match r.u8()? {
                0 => OperationTemplate::Fusion,
                1 => OperationTemplate::Remplacement,
                2 => OperationTemplate::Creation,
                3 => OperationTemplate::SansCreation,
                4 => OperationTemplate::Suppression,
                _ => return Err(corrompue("opération invalide")),
            };
            let valeur = r.valeur()?;
            let origine = r.valeur()?;
            let flags = r.u8()?;
            if flags & !0b111 != 0 {
                return Err(corrompue("indicateurs de nœud invalides"));
            }
            let preexistant = flags & 0b001 != 0;
            let ecrit_valeur = flags & 0b010 != 0;
            let insertion_explicite = flags & 0b100 != 0;
            let position = r.position()?;
            let origine_liste = r.position()?;
            let count_freres = r.compteur_borne()?;
            let mut ordre_freres_origine = Vec::with_capacity(count_freres);
            for _ in 0..count_freres {
                let chemin = CheminDonnees::analyser(&r.chaine()?)
                    .map_err(|_| corrompue("chemin de liste invalide"))?;
                ordre_freres_origine.push(chemin);
            }
            let supprime = if r.u8()? != 0 {
                let count = r.compteur_borne()?;
                let mut noeuds = Vec::with_capacity(count);
                for _ in 0..count {
                    let chemin = CheminDonnees::analyser(&r.chaine()?)
                        .map_err(|_| corrompue("chemin de sous-arbre invalide"))?;
                    noeuds.push(NoeudSauve {
                        chemin,
                        valeur: r.valeur()?,
                    });
                }
                Some(noeuds)
            } else {
                None
            };
            entries.push(EntreeMemoire {
                equipement,
                chemin,
                operation,
                valeur,
                origine,
                preexistant,
                ecrit_valeur,
                insertion_explicite,
                position,
                origine_liste,
                ordre_freres_origine,
                supprime,
            });
        }
        if instances.insert(id, entries).is_some() {
            return Err(corrompue("instance dupliquée"));
        }
    }
    if r.p != bytes.len() {
        return Err(corrompue("octets surnuméraires"));
    }
    Ok(instances)
}

fn lire<T: std::str::FromStr>(texte: &str) -> Result<T, ErreurService> {
    texte.parse().map_err(|_| corrompue("valeur invalide"))
}
struct Lecteur<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Lecteur<'a> {
    fn compteur_borne(&mut self) -> Result<usize, ErreurService> {
        let count = self.u32()? as usize;
        if count > self.b.len().saturating_sub(self.p) {
            return Err(corrompue("compteur supérieur aux données restantes"));
        }
        Ok(count)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ErreurService> {
        let end = self
            .p
            .checked_add(n)
            .ok_or_else(|| corrompue("taille invalide"))?;
        let x = self
            .b
            .get(self.p..end)
            .ok_or_else(|| corrompue("données tronquées"))?;
        self.p = end;
        Ok(x)
    }
    fn u8(&mut self) -> Result<u8, ErreurService> {
        Ok(*self
            .take(1)?
            .first()
            .ok_or_else(|| corrompue("octet absent"))?)
    }
    fn u32(&mut self) -> Result<u32, ErreurService> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| corrompue("entier tronqué"))?,
        ))
    }
    fn chaine(&mut self) -> Result<String, ErreurService> {
        let n = self.u32()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| corrompue("texte UTF-8 invalide"))
    }
    fn position(&mut self) -> Result<Option<PositionInsertion>, ErreurService> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(PositionInsertion::Premier),
            2 => Some(PositionInsertion::Dernier),
            t @ 3..=4 => {
                let s = self.chaine()?;
                let p = CheminDonnees::analyser(&s).map_err(|_| corrompue("position invalide"))?;
                let e = p
                    .derniere_etape()
                    .cloned()
                    .ok_or_else(|| corrompue("position vide"))?;
                Some(if t == 3 {
                    PositionInsertion::Avant(e)
                } else {
                    PositionInsertion::Apres(e)
                })
            }
            _ => return Err(corrompue("position invalide")),
        })
    }
    fn valeur(&mut self) -> Result<Option<Valeur>, ErreurService> {
        let tag = self.u8()?;
        if tag == 0 {
            return Ok(None);
        }
        let s = self.chaine()?;
        let v = match tag {
            1 => Valeur::Int8(lire::<i8>(&s)?),
            2 => Valeur::Int16(lire::<i16>(&s)?),
            3 => Valeur::Int32(lire::<i32>(&s)?),
            4 => Valeur::Int64(lire::<i64>(&s)?),
            5 => Valeur::Uint8(lire::<u8>(&s)?),
            6 => Valeur::Uint16(lire::<u16>(&s)?),
            7 => Valeur::Uint32(lire::<u32>(&s)?),
            8 => Valeur::Uint64(lire::<u64>(&s)?),
            9 => {
                let (a, b) = s
                    .split_once(':')
                    .ok_or_else(|| corrompue("décimal invalide"))?;
                Valeur::Decimal64 {
                    mantisse: lire::<i64>(a)?,
                    chiffres: lire::<u8>(b)?,
                }
            }
            10 => Valeur::Chaine(s),
            11 => Valeur::Booleen(lire::<bool>(&s)?),
            12 => Valeur::Enumeration(s),
            13 => Valeur::Bits(s.split('\0').map(str::to_owned).collect()),
            14 => {
                let mut v = Vec::new();
                for pair in s.as_bytes().chunks(2) {
                    let t = std::str::from_utf8(pair).map_err(|_| corrompue("binaire invalide"))?;
                    v.push(u8::from_str_radix(t, 16).map_err(|_| corrompue("binaire invalide"))?)
                }
                Valeur::Binaire(v)
            }
            15 => {
                let (a, b) = s
                    .split_once(':')
                    .ok_or_else(|| corrompue("identité invalide"))?;
                Valeur::Identityref(nos_yang::contexte::Identite::nouvelle(a, b))
            }
            16 => Valeur::Vide,
            17 => Valeur::InstanceIdentifier(
                CheminDonnees::analyser(&s).map_err(|_| corrompue("identifiant invalide"))?,
            ),
            _ => return Err(corrompue("type de valeur invalide")),
        };
        Ok(Some(v))
    }
}

impl std::fmt::Display for IdInstance {
    /// Le texte canonique.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Une modification d'une instance (`get-modifications`). `Debug` est manuel : équipement, chemin et
/// opération, jamais les valeurs (`BRIEF-SEC-5`).
///
/// `operation` est `Creation` (nœud créé par l'instance), `Fusion` (nœud ou valeur modifié, nœud
/// préexistant), `Remplacement` ou `Suppression`. `valeur_origine` : valeur de la feuille avant toute
/// instance (`None` si la feuille n'existait pas ou si le nœud n'a pas de valeur).
///
/// ```
/// use nos_services::memoire::ModificationInstance;
/// use nos_services::template::OperationTemplate;
///
/// # fn exemple(chemin: nos_data::chemin::CheminDonnees) {
/// let m = ModificationInstance {
///     equipement: "r1".to_owned(),
///     chemin,
///     operation: OperationTemplate::Creation,
///     valeur: None,
///     valeur_origine: None,
///     position: None,
/// };
/// assert_eq!(m.equipement, "r1");
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ModificationInstance {
    /// Équipement.
    pub equipement: String,
    /// Chemin relatif à la config de l'équipement.
    pub chemin: CheminDonnees,
    /// Opération.
    pub operation: OperationTemplate,
    /// Valeur écrite (feuilles et entrées de feuille-liste).
    pub valeur: Option<Valeur>,
    /// Valeur d'origine.
    pub valeur_origine: Option<Valeur>,
    /// Liste `ordered-by user` : position demandée par l'instance (vue directe) ou position
    /// d'origine à restituer (vue inverse) ; `None` ailleurs.
    pub position: Option<PositionInsertion>,
}

impl std::fmt::Debug for ModificationInstance {
    /// Équipement, chemin, opération ; valeurs seulement signalées.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModificationInstance")
            .field("equipement", &self.equipement)
            .field("chemin", &self.chemin.to_string())
            .field("operation", &self.operation)
            .field("valeur", &self.valeur.is_some())
            .field("valeur_origine", &self.valeur_origine.is_some())
            .finish()
    }
}

/// Différence nette produite par `enregistrer` ou `inverse`, par équipement.
///
/// ```
/// use nos_services::memoire::ModificationsNettes;
/// use std::collections::BTreeMap;
///
/// let m = ModificationsNettes::nouvelle(BTreeMap::new());
/// assert!(m.differences().is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct ModificationsNettes {
    differences: BTreeMap<String, Difference>,
}

impl ModificationsNettes {
    /// Construit sans contrôle. Fonction écrite.
    pub fn nouvelle(differences: BTreeMap<String, Difference>) -> ModificationsNettes {
        ModificationsNettes { differences }
    }

    /// Différence entre `configs` avant et après, pour les seuls équipements dont elle n'est pas vide.
    /// Fonction écrite.
    pub fn differences(&self) -> &BTreeMap<String, Difference> {
        &self.differences
    }
}

/// Mémoire de toutes les instances de service. `Clone` (le cycle travaille sur une copie),
/// `PartialEq` (deux mémoires égales ont les mêmes instances, compteurs, pointeurs et modifications).
///
/// ```
/// use nos_services::memoire::MemoireService;
///
/// let m = MemoireService::nouvelle();
/// let _copie = m.clone();
/// ```
pub struct MemoireService {
    instances: TablePartagee<IdInstance, Arc<Vec<EntreeMemoire>>>,
    /// Index inverse des nœuds vers leurs écrivains, maintenu aux mutations.
    index_noeuds: TablePartagee<CleNoeud, Arc<EnsemblePartage<IdInstance>>>,
    index_listes: TablePartagee<CleListe, Arc<EnsemblePartage<IdInstance>>>,
    index_ordres_origine: TablePartagee<CleListe, Arc<Vec<CheminDonnees>>>,
}

impl Clone for MemoireService {
    fn clone(&self) -> Self {
        Self {
            instances: self.instances.clone(),
            index_noeuds: self.index_noeuds.clone(),
            index_listes: self.index_listes.clone(),
            index_ordres_origine: self.index_ordres_origine.clone(),
        }
    }
}

impl PartialEq for MemoireService {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.instances.0, &other.instances.0) || self.instances == other.instances
    }
}

impl Eq for MemoireService {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EntreeMemoire {
    equipement: String,
    chemin: CheminDonnees,
    operation: OperationTemplate,
    valeur: Option<Valeur>,
    origine: Option<Valeur>,
    preexistant: bool,
    ecrit_valeur: bool,
    insertion_explicite: bool,
    position: Option<PositionInsertion>,
    origine_liste: Option<PositionInsertion>,
    ordre_freres_origine: Vec<CheminDonnees>,
    supprime: Option<Vec<NoeudSauve>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NoeudSauve {
    chemin: CheminDonnees,
    valeur: Option<Valeur>,
}

impl std::fmt::Debug for MemoireService {
    /// Nombre d'instances seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoireService")
            .field("instances", &self.instances.len())
            .finish()
    }
}

impl MemoireService {
    /// Mémoire vide. Fonction écrite.
    pub fn nouvelle() -> MemoireService {
        MemoireService {
            instances: TablePartagee::nouvelle(),
            index_noeuds: TablePartagee::nouvelle(),
            index_listes: TablePartagee::nouvelle(),
            index_ordres_origine: TablePartagee::nouvelle(),
        }
    }

    fn reconstruire_index(
        instances: &BTreeMap<IdInstance, Vec<EntreeMemoire>>,
    ) -> BTreeMap<CleNoeud, BTreeSet<IdInstance>> {
        let mut index = BTreeMap::<CleNoeud, BTreeSet<IdInstance>>::new();
        for (id, entrees) in instances {
            for entree in entrees {
                index
                    .entry((entree.equipement.clone(), entree.chemin.clone()))
                    .or_default()
                    .insert(id.clone());
            }
        }
        index
    }

    fn reconstruire_index_listes(
        instances: &BTreeMap<IdInstance, Vec<EntreeMemoire>>,
    ) -> BTreeMap<CleListe, BTreeSet<IdInstance>> {
        let mut index = BTreeMap::<CleListe, BTreeSet<IdInstance>>::new();
        for (id, entrees) in instances {
            for entree in entrees {
                if let Some(cle) = cle_liste(&entree.equipement, &entree.chemin) {
                    index.entry(cle).or_default().insert(id.clone());
                }
            }
        }
        index
    }

    fn reconstruire_index_ordres(
        instances: &BTreeMap<IdInstance, Vec<EntreeMemoire>>,
    ) -> BTreeMap<CleListe, Vec<CheminDonnees>> {
        let mut index = BTreeMap::new();
        for entrees in instances.values() {
            for entree in entrees
                .iter()
                .filter(|entree| !entree.ordre_freres_origine.is_empty())
            {
                if let Some(cle) = cle_liste(&entree.equipement, &entree.chemin) {
                    index
                        .entry(cle)
                        .or_insert_with(|| entree.ordre_freres_origine.clone());
                }
            }
        }
        index
    }

    /// Applique les effets de `instance` à `configs`, note ce qui est nécessaire pour les défaire, et
    /// rend la différence nette. Erreurs dans l'ordre : `InstanceDejaExistante`, `SchemaEquipementAbsent`
    /// (équipement de l'effet absent de `configs` : `enregistrer` est **strict** ; c'est `CycleServices::calculer` qui ajoute une config vide pour un équipement que `FournisseurSchemas` connaît), `Donnees` (chemin ou valeur refusés). En cas
    /// d'erreur `self` et `configs` sont **inchangés**.
    ///
    /// ```no_run
    /// # use nos_services::memoire::*;
    /// # use nos_services::template::evaluation::Effets;
    /// # fn exemple(m: &mut MemoireService, i: &IdInstance, c: &mut EtatEquipements, e: &Effets) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let nettes = m.enregistrer(i, c, e)?;
    /// println!("{}", nettes.differences().len());
    /// # Ok(()) }
    /// ```
    pub fn enregistrer(
        &mut self,
        instance: &IdInstance,
        configs: &mut EtatEquipements,
        effets: &Effets,
    ) -> Result<ModificationsNettes, ErreurService> {
        if self.instances.contains_key(instance) {
            return Err(ErreurService::InstanceDejaExistante {
                instance: instance.clone(),
            });
        }
        let mut travail = BTreeMap::<String, ArbreDonnees>::new();
        let mut avant = BTreeMap::<String, ArbreDonnees>::new();
        let mut entrees = Vec::<EntreeMemoire>::new();
        let mut index_entrees = BTreeMap::<CleNoeud, usize>::new();
        let mut ordres_entrees = BTreeMap::<CleListe, Vec<CheminDonnees>>::new();
        for effet in effets.effets() {
            if !travail.contains_key(&effet.equipement) {
                let Some(original) = configs.get(&effet.equipement) else {
                    return Err(ErreurService::SchemaEquipementAbsent {
                        equipement: effet.equipement.clone(),
                    });
                };
                avant.insert(effet.equipement.clone(), original.clone());
                travail.insert(effet.equipement.clone(), original.clone());
            }
            let Some(arbre_avant_ref) = travail.get(&effet.equipement) else {
                return Err(ErreurService::SchemaEquipementAbsent {
                    equipement: effet.equipement.clone(),
                });
            };
            let infos_avant = infos_noeuds_cibles(arbre_avant_ref, &effet.chemin);
            let position_directe = (effet.insertion.is_some()
                || matches!(
                    effet.operation,
                    OperationTemplate::Suppression | OperationTemplate::Remplacement
                ))
            .then(|| position_noeud(arbre_avant_ref, &effet.chemin))
            .flatten();
            let ordre_freres_avant = if effet.insertion.is_some() && position_directe.is_some() {
                let parent = effet.chemin.parent();
                let dernier = effet.chemin.derniere_etape();
                let courant = enfants_du_parent(arbre_avant_ref, parent.as_ref())
                    .into_iter()
                    .filter(|chemin| {
                        chemin
                            .derniere_etape()
                            .zip(dernier)
                            .is_some_and(|(a, b)| a.module == b.module && a.nom == b.nom)
                    })
                    .collect::<Vec<_>>();
                effet
                    .chemin
                    .derniere_etape()
                    .and_then(|etape| {
                        ordres_entrees
                            .get(&(
                                effet.equipement.clone(),
                                parent.clone(),
                                etape.module.clone(),
                                etape.nom.clone(),
                            ))
                            .cloned()
                    })
                    .or_else(|| {
                        effet.chemin.derniere_etape().and_then(|etape| {
                            self.index_ordres_origine
                                .get(&(
                                    effet.equipement.clone(),
                                    parent.clone(),
                                    etape.module.clone(),
                                    etape.nom.clone(),
                                ))
                                .map(|ordre| ordre.as_ref().clone())
                        })
                    })
                    .unwrap_or(courant)
            } else {
                Vec::new()
            };
            let supprime = if matches!(
                effet.operation,
                OperationTemplate::Suppression | OperationTemplate::Remplacement
            ) {
                sauver_sous_arbre(arbre_avant_ref, &effet.chemin)
            } else {
                None
            };
            let positions_locales_origine = if matches!(
                effet.operation,
                OperationTemplate::Suppression | OperationTemplate::Remplacement
            ) {
                infos_avant
                    .keys()
                    .filter_map(|chemin| {
                        position_noeud(arbre_avant_ref, chemin)
                            .map(|position| (chemin.clone(), position))
                    })
                    .collect()
            } else {
                position_directe
                    .clone()
                    .map(|position| BTreeMap::from([(effet.chemin.clone(), position)]))
                    .unwrap_or_default()
            };
            appliquer_effet(
                travail.get_mut(&effet.equipement).ok_or_else(|| {
                    ErreurService::SchemaEquipementAbsent {
                        equipement: effet.equipement.clone(),
                    }
                })?,
                effet,
            )?;
            let arbre_apres = travail.get(&effet.equipement).ok_or_else(|| {
                ErreurService::SchemaEquipementAbsent {
                    equipement: effet.equipement.clone(),
                }
            })?;
            let infos_apres = infos_noeuds_cibles(arbre_apres, &effet.chemin);
            let position_changee = position_directe.is_some()
                && position_noeud(arbre_apres, &effet.chemin) != position_directe;
            let ordre_freres_origine = if position_changee {
                ordre_freres_avant
            } else {
                Vec::new()
            };
            let chemins = infos_avant
                .keys()
                .chain(infos_apres.keys())
                .cloned()
                .collect::<BTreeSet<_>>();
            for chemin in chemins {
                let avant_noeud = infos_avant.get(&chemin);
                let apres_noeud = infos_apres.get(&chemin);
                if avant_noeud.is_none() && apres_noeud.is_none() {
                    continue;
                }
                if !avant_noeud
                    .or(apres_noeud)
                    .is_some_and(|(_, suivable)| *suivable)
                {
                    continue;
                }
                let operation = if apres_noeud.is_none() {
                    OperationTemplate::Suppression
                } else if chemin == effet.chemin {
                    effet.operation
                } else if avant_noeud.is_none() {
                    OperationTemplate::Creation
                } else {
                    OperationTemplate::Fusion
                };
                let key = (effet.equipement.clone(), chemin.clone());
                let inherited = index_entrees
                    .get(&key)
                    .and_then(|index| entrees.get(*index))
                    .or_else(|| {
                        self.index_noeuds
                            .get(&(effet.equipement.clone(), chemin.clone()))
                            .and_then(|ids| {
                                ids.premier().into_iter().find_map(|id| {
                                    self.instances.get(id)?.iter().find(|e| {
                                        e.equipement == effet.equipement && e.chemin == chemin
                                    })
                                })
                            })
                    });
                let entree = EntreeMemoire {
                    equipement: effet.equipement.clone(),
                    chemin: chemin.clone(),
                    operation,
                    valeur: if apres_noeud.is_none() {
                        avant_noeud.and_then(|(v, _)| v.clone())
                    } else if chemin == effet.chemin {
                        effet.valeur.clone()
                    } else {
                        apres_noeud.and_then(|(v, _)| v.clone())
                    },
                    origine: inherited.map_or_else(
                        || avant_noeud.and_then(|(v, _)| v.clone()),
                        |e| e.origine.clone(),
                    ),
                    preexistant: inherited.map_or(avant_noeud.is_some(), |e| e.preexistant),
                    ecrit_valeur: if chemin == effet.chemin {
                        effet.valeur.is_some()
                    } else {
                        index_entrees
                            .get(&key)
                            .and_then(|index| entrees.get(*index))
                            .is_some_and(|e| e.ecrit_valeur)
                    },
                    insertion_explicite: if chemin == effet.chemin {
                        effet.insertion.is_some()
                    } else {
                        index_entrees
                            .get(&key)
                            .and_then(|index| entrees.get(*index))
                            .is_some_and(|e| e.insertion_explicite)
                    },
                    position: if chemin == effet.chemin {
                        effet.insertion.clone().or_else(|| {
                            (avant_noeud.is_none() && apres_noeud.is_some())
                                .then(|| position_noeud(arbre_apres, &chemin))
                                .flatten()
                        })
                    } else {
                        index_entrees
                            .get(&key)
                            .and_then(|index| entrees.get(*index))
                            .and_then(|e| e.position.clone())
                    },
                    origine_liste: inherited
                        .and_then(|e| e.origine_liste.clone())
                        .or_else(|| positions_locales_origine.get(&chemin).cloned())
                        .or_else(|| {
                            (chemin == effet.chemin && position_directe.is_some())
                                .then(|| position_directe.clone())
                                .flatten()
                        }),
                    ordre_freres_origine: inherited.map_or_else(
                        || {
                            if chemin == effet.chemin {
                                ordre_freres_origine.clone()
                            } else {
                                Vec::new()
                            }
                        },
                        |e| {
                            if e.ordre_freres_origine.is_empty() {
                                ordre_freres_origine.clone()
                            } else {
                                e.ordre_freres_origine.clone()
                            }
                        },
                    ),
                    supprime: if chemin == effet.chemin {
                        supprime.clone()
                    } else {
                        None
                    },
                };
                if !entree.ordre_freres_origine.is_empty()
                    && let Some(etape) = entree.chemin.derniere_etape()
                {
                    ordres_entrees
                        .entry((
                            entree.equipement.clone(),
                            entree.chemin.parent(),
                            etape.module.clone(),
                            etape.nom.clone(),
                        ))
                        .or_insert_with(|| entree.ordre_freres_origine.clone());
                }
                if let Some(index) = index_entrees.get(&key).copied() {
                    entrees[index] = entree;
                } else {
                    index_entrees.insert(key, entrees.len());
                    entrees.push(entree);
                }
            }
        }
        let nettes = differences(&avant, &travail)?;
        for (equipement, arbre) in travail {
            configs.insert(equipement, arbre);
        }
        for entree in entrees.iter() {
            Arc::make_mut(self.index_noeuds.get_mut_or_insert_with(
                (entree.equipement.clone(), entree.chemin.clone()),
                || Arc::new(EnsemblePartage::nouveau()),
            ))
            .insert(instance.clone());
            if let Some(cle) = cle_liste(&entree.equipement, &entree.chemin) {
                Arc::make_mut(
                    self.index_listes.get_mut_or_insert_with(cle.clone(), || {
                        Arc::new(EnsemblePartage::nouveau())
                    }),
                )
                .insert(instance.clone());
                if !entree.ordre_freres_origine.is_empty()
                    && !self.index_ordres_origine.contains_key(&cle)
                {
                    self.index_ordres_origine
                        .insert(cle, Arc::new(entree.ordre_freres_origine.clone()));
                }
            }
        }
        self.instances.insert(instance.clone(), Arc::new(entrees));
        Ok(nettes)
    }

    /// Défait l'instance (règles du §4 de la proposition) et l'oublie. Erreurs : `InstanceInconnue`,
    /// `Donnees`. En cas d'erreur, rien n'est changé.
    ///
    /// ```no_run
    /// # use nos_services::memoire::*;
    /// # fn exemple(m: &mut MemoireService, i: &IdInstance, c: &mut EtatEquipements) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _nettes = m.inverse(i, c)?;
    /// # Ok(()) }
    /// ```
    pub fn inverse(
        &mut self,
        instance: &IdInstance,
        configs: &mut EtatEquipements,
    ) -> Result<ModificationsNettes, ErreurService> {
        let entrees = self
            .instances
            .get(instance)
            .ok_or_else(|| ErreurService::InstanceInconnue {
                instance: instance.clone(),
            })?
            .clone();
        let racines_sous_arbres = entrees
            .iter()
            .filter(|e| e.supprime.is_some())
            .map(|e| (e.equipement.clone(), e.chemin.clone()))
            .collect::<BTreeSet<_>>();
        let mut travail = BTreeMap::<String, ArbreDonnees>::new();
        let mut avant = BTreeMap::<String, ArbreDonnees>::new();
        for entree in entrees.iter().rev() {
            let restaure_par_sous_arbre = entree.operation == OperationTemplate::Suppression
                && (1..entree.chemin.profondeur()).any(|profondeur| {
                    let parent =
                        CheminDonnees::depuis_etapes(entree.chemin.etapes()[..profondeur].to_vec());
                    racines_sous_arbres.contains(&(entree.equipement.clone(), parent))
                });
            if restaure_par_sous_arbre {
                continue;
            }
            let references = self
                .index_noeuds
                .get(&(entree.equipement.clone(), entree.chemin.clone()))
                .is_some_and(|ids| ids.iter().any(|id| id != instance));
            if !travail.contains_key(&entree.equipement) {
                let original = configs.get(&entree.equipement).ok_or_else(|| {
                    ErreurService::SchemaEquipementAbsent {
                        equipement: entree.equipement.clone(),
                    }
                })?;
                avant.insert(entree.equipement.clone(), original.clone());
                travail.insert(entree.equipement.clone(), original.clone());
            }
            let arbre = travail.get_mut(&entree.equipement).ok_or_else(|| {
                ErreurService::SchemaEquipementAbsent {
                    equipement: entree.equipement.clone(),
                }
            })?;
            if references && entree.position.is_some() {
                let position_recente = self
                    .index_noeuds
                    .get(&(entree.equipement.clone(), entree.chemin.clone()))
                    .and_then(|ids| {
                        ids.iter_ordonnee()
                            .rev()
                            .filter(|id| *id != instance)
                            .find_map(|id| {
                                self.instances
                                    .get(id)?
                                    .iter()
                                    .find(|e| {
                                        e.equipement == entree.equipement
                                            && e.chemin == entree.chemin
                                    })?
                                    .position
                                    .as_ref()
                            })
                    });
                if let Some(position) = position_recente
                    && reference_position_presente(arbre, &entree.chemin, position)
                {
                    placer(arbre, &entree.chemin, position).map_err(donnees)?;
                }
            }
            if !references {
                if entree.preexistant {
                    if let Some(valeur) = &entree.origine {
                        arbre
                            .definir_feuille(&entree.chemin, valeur.clone())
                            .map_err(donnees)?;
                    } else if entree.ecrit_valeur && arbre.obtenir(&entree.chemin).is_some() {
                        arbre.supprimer(&entree.chemin).map_err(donnees)?;
                    }
                    if let Some(position) = &entree.origine_liste
                        && reference_position_presente(arbre, &entree.chemin, position)
                    {
                        placer(arbre, &entree.chemin, position).map_err(donnees)?;
                    }
                } else if arbre.obtenir(&entree.chemin).is_some() {
                    arbre.supprimer(&entree.chemin).map_err(donnees)?;
                }
            }
            if !references
                && arbre.obtenir(&entree.chemin).is_none()
                && let Some(s) = &entree.supprime
            {
                restaurer_sous_arbre(arbre, s)?;
            }
        }
        for entree in entrees.iter() {
            if entree.ordre_freres_origine.is_empty() {
                continue;
            }
            let liste_encore_referencee = cle_liste(&entree.equipement, &entree.chemin)
                .and_then(|cle| self.index_listes.get(&cle))
                .is_some_and(|ids| ids.iter().any(|id| id != instance));
            if liste_encore_referencee {
                continue;
            }
            let Some(arbre) = travail.get_mut(&entree.equipement) else {
                continue;
            };
            let presentes: Vec<_> = entree
                .ordre_freres_origine
                .iter()
                .filter(|chemin| arbre.obtenir(chemin).is_some())
                .cloned()
                .collect();
            for chemin in &presentes {
                let encore_reference = self
                    .index_noeuds
                    .get(&(entree.equipement.clone(), chemin.clone()))
                    .is_some_and(|ids| ids.iter().any(|id| id != instance));
                if encore_reference {
                    continue;
                }
                if let Some(position) = position_dans_ordre(&presentes, chemin) {
                    placer(arbre, chemin, &position).map_err(donnees)?;
                }
            }
        }
        let nettes = differences(&avant, &travail)?;
        for (equipement, arbre) in travail {
            configs.insert(equipement, arbre);
        }
        let mut ordres_a_transmettre = BTreeMap::<CleListe, Vec<CheminDonnees>>::new();
        for entree in entrees.iter() {
            if !entree.ordre_freres_origine.is_empty()
                && let Some(cle) = cle_liste(&entree.equipement, &entree.chemin)
            {
                ordres_a_transmettre
                    .entry(cle)
                    .or_insert_with(|| entree.ordre_freres_origine.clone());
            }
        }
        for (cle, ordre) in ordres_a_transmettre {
            let ids = self
                .index_listes
                .get(&cle)
                .map(|ids| ids.as_ref().clone())
                .unwrap_or_else(EnsemblePartage::nouveau);
            for id in ids.iter_ordonnee().filter(|id| *id != instance) {
                if let Some(autres) = self.instances.get_mut(id)
                    && let Some(autre) = Arc::make_mut(autres).iter_mut().find(|autre| {
                        cle_liste(&autre.equipement, &autre.chemin).as_ref() == Some(&cle)
                    })
                {
                    if autre.ordre_freres_origine.is_empty() {
                        autre.ordre_freres_origine = ordre;
                    }
                    break;
                }
            }
        }
        self.instances.remove(instance);
        let listes_avec_ordre = entrees
            .iter()
            .filter(|entree| !entree.ordre_freres_origine.is_empty())
            .filter_map(|entree| cle_liste(&entree.equipement, &entree.chemin))
            .collect::<BTreeSet<_>>();
        for entree in entrees.iter() {
            let key = (entree.equipement.clone(), entree.chemin.clone());
            if let Some(ids) = self.index_noeuds.get_mut(&key) {
                let ids = Arc::make_mut(ids);
                ids.remove(instance);
                if ids.is_empty() {
                    self.index_noeuds.remove(&key);
                }
            }
            if let Some(cle) = cle_liste(&entree.equipement, &entree.chemin)
                && let Some(ids) = self.index_listes.get_mut(&cle)
            {
                let ids = Arc::make_mut(ids);
                ids.remove(instance);
                if ids.is_empty() {
                    self.index_listes.remove(&cle);
                    self.index_ordres_origine.remove(&cle);
                }
            }
        }
        for cle in listes_avec_ordre {
            let ordre = self.index_listes.get(&cle).and_then(|ids| {
                ids.iter().find_map(|id| {
                    self.instances
                        .get(id)?
                        .iter()
                        .find(|entree| {
                            cle_liste(&entree.equipement, &entree.chemin).as_ref() == Some(&cle)
                                && !entree.ordre_freres_origine.is_empty()
                        })
                        .map(|entree| entree.ordre_freres_origine.clone())
                })
            });
            if let Some(ordre) = ordre {
                self.index_ordres_origine.insert(cle, Arc::new(ordre));
            } else {
                self.index_ordres_origine.remove(&cle);
            }
        }
        Ok(nettes)
    }

    /// Vue directe de `get-modifications` : ce que l'instance a modifié, « comme si elle était seule »,
    /// triée par (équipement, chemin). Erreur : `InstanceInconnue`.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
    /// for modification in m.modifications(i)? {
    ///     println!("{} {}", modification.equipement, modification.chemin);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn modifications(
        &self,
        instance: &IdInstance,
    ) -> Result<Vec<ModificationInstance>, ErreurService> {
        let entries =
            self.instances
                .get(instance)
                .ok_or_else(|| ErreurService::InstanceInconnue {
                    instance: instance.clone(),
                })?;
        let roots = entries
            .iter()
            .filter(|e| e.supprime.is_some())
            .map(|e| (e.equipement.as_str(), e.chemin.clone()))
            .collect::<BTreeSet<_>>();
        let mut result = entries
            .iter()
            .filter(|e| {
                let sous_arbre_supprime = (1..e.chemin.profondeur()).any(|depth| {
                    let parent = CheminDonnees::depuis_etapes(e.chemin.etapes()[..depth].to_vec());
                    roots.contains(&(e.equipement.as_str(), parent))
                });
                !sous_arbre_supprime
                    && (e.position.is_some()
                        || !e.preexistant
                        || e.valeur != e.origine
                        || matches!(
                            e.operation,
                            OperationTemplate::Suppression | OperationTemplate::Remplacement
                        ))
            })
            .map(|e| ModificationInstance {
                equipement: e.equipement.clone(),
                chemin: e.chemin.clone(),
                operation: if e.preexistant {
                    e.operation
                } else {
                    OperationTemplate::Creation
                },
                valeur: e.valeur.clone(),
                valeur_origine: e.origine.clone(),
                position: e.insertion_explicite.then(|| e.position.clone()).flatten(),
            })
            .collect::<Vec<_>>();
        result.sort_by(|a, b| (&a.equipement, &a.chemin).cmp(&(&b.equipement, &b.chemin)));
        Ok(result)
    }

    /// Vue inverse de `get-modifications` (`--inverse`) : ce qui défait l'instance « comme si elle
    /// était la dernière » (chaque nœud créé devient une `Suppression`, chaque valeur écrasée revient
    /// à sa valeur d'origine, chaque sous-arbre supprimé est recréé nœud par nœud). Ne change rien.
    /// Erreur : `InstanceInconnue`.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _inverse = m.modifications_inverses(i)?;
    /// # Ok(()) }
    /// ```
    pub fn modifications_inverses(
        &self,
        instance: &IdInstance,
    ) -> Result<Vec<ModificationInstance>, ErreurService> {
        let mut result = self.modifications(instance)?;
        let entries_by_node = self.instances.get(instance).map(|entries| {
            entries
                .iter()
                .map(|entry| ((entry.equipement.as_str(), &entry.chemin), entry))
                .collect::<BTreeMap<_, _>>()
        });
        for m in &mut result {
            if let Some(e) = entries_by_node
                .as_ref()
                .and_then(|entries| entries.get(&(m.equipement.as_str(), &m.chemin)))
                .copied()
            {
                if matches!(
                    e.operation,
                    OperationTemplate::Suppression | OperationTemplate::Remplacement
                ) {
                    m.operation = OperationTemplate::Creation;
                    m.valeur = e.valeur.clone();
                } else {
                    m.operation = if e.origine.is_some() {
                        OperationTemplate::Fusion
                    } else {
                        OperationTemplate::Suppression
                    };
                    m.valeur = e.origine.clone();
                    m.position = e.origine_liste.clone();
                }
            }
        }
        if let Some(entries) = self.instances.get(instance) {
            for entree in entries.iter() {
                if let Some(noeuds) = &entree.supprime {
                    result.extend(noeuds.iter().skip(1).map(|n| ModificationInstance {
                        equipement: entree.equipement.clone(),
                        chemin: n.chemin.clone(),
                        operation: OperationTemplate::Creation,
                        valeur: n.valeur.clone(),
                        valeur_origine: None,
                        position: None,
                    }));
                }
            }
        }
        result.sort_by(|a, b| (&a.equipement, &a.chemin).cmp(&(&b.equipement, &b.chemin)));
        Ok(result)
    }

    /// Instances qui référencent le nœud (vide si aucune ou nœud inconnu).
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, c: &nos_data::chemin::CheminDonnees) {
    /// let _ids = m.pointeurs_arriere("r1", c);
    /// # }
    /// ```
    pub fn pointeurs_arriere(
        &self,
        equipement: &str,
        chemin: &CheminDonnees,
    ) -> BTreeSet<IdInstance> {
        self.index_noeuds
            .get(&(equipement.to_owned(), chemin.clone()))
            .map(|ids| ids.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Compteur de références du nœud : nombre de pointeurs arrière, plus 1 si le nœud existait avant
    /// la première instance. `None` si la mémoire ne connaît pas le nœud.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, c: &nos_data::chemin::CheminDonnees) {
    /// assert!(m.compteur("r1", c).is_none() || m.compteur("r1", c) >= Some(1));
    /// # }
    /// ```
    pub fn compteur(&self, equipement: &str, chemin: &CheminDonnees) -> Option<u32> {
        let refs = self
            .index_noeuds
            .get(&(equipement.to_owned(), chemin.clone()))?;
        let base = refs.premier().into_iter().find_map(|id| {
            self.instances
                .get(id)?
                .iter()
                .find(|e| e.equipement == equipement && &e.chemin == chemin)
                .map(|e| e.preexistant)
        })?;
        u32::try_from(refs.len()).ok()?.checked_add(u32::from(base))
    }

    /// Équipements sur lesquels l'instance a au moins une entrée, même si les effets n'ont
    /// produit aucune différence nette.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _equipements = m.equipements_instance(i)?;
    /// # Ok(()) }
    /// ```
    pub fn equipements_instance(
        &self,
        instance: &IdInstance,
    ) -> Result<BTreeSet<String>, ErreurService> {
        let entries =
            self.instances
                .get(instance)
                .ok_or_else(|| ErreurService::InstanceInconnue {
                    instance: instance.clone(),
                })?;
        Ok(entries.iter().map(|e| e.equipement.clone()).collect())
    }

    /// Valeur(s) finale(s) imposée(s) par l'instance sur ce nœud. La réponse conserve l'écriture
    /// même lorsque sa valeur égale l'origine et que `modifications` ne la rend pas.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance, c: &nos_data::chemin::CheminDonnees) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _journal = m.journal_valeurs_ecrites(i, "r1", c)?;
    /// # Ok(()) }
    /// ```
    pub fn journal_valeurs_ecrites(
        &self,
        instance: &IdInstance,
        equipement: &str,
        chemin: &CheminDonnees,
    ) -> Result<Vec<Option<Valeur>>, ErreurService> {
        let entries =
            self.instances
                .get(instance)
                .ok_or_else(|| ErreurService::InstanceInconnue {
                    instance: instance.clone(),
                })?;
        Ok(entries
            .iter()
            .filter(|e| e.equipement == equipement && &e.chemin == chemin && e.ecrit_valeur)
            .map(|e| e.valeur.clone())
            .collect())
    }

    /// Instances ayant écrit ou référencé ce nœud, en ordre déterministe.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, c: &nos_data::chemin::CheminDonnees) {
    /// let _ecrivains = m.instances_ecrivaines("r1", c);
    /// # }
    /// ```
    pub fn instances_ecrivaines(
        &self,
        equipement: &str,
        chemin: &CheminDonnees,
    ) -> BTreeSet<IdInstance> {
        self.pointeurs_arriere(equipement, chemin)
    }

    /// Les instances connues, triées.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService) {
    /// let _ids = m.instances();
    /// # }
    /// ```
    pub fn instances(&self) -> Vec<IdInstance> {
        self.instances.keys().cloned().collect()
    }

    /// `true` si l'instance est connue.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance) {
    /// let _connue = m.contient(i);
    /// # }
    /// ```
    pub fn contient(&self, instance: &IdInstance) -> bool {
        self.instances.contains_key(instance)
    }

    /// Octets déterministes et versionnés : en-tête de 6 octets (`NOSM` puis la version du format en
    /// `u16` gros-boutiste, 1 aujourd'hui), puis une charge libre. Mêmes données, mêmes octets.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService) {
    /// let octets = m.vers_octets();
    /// assert_eq!(&octets[..4], b"NOSM");
    /// # }
    /// ```
    pub fn vers_octets(&self) -> Vec<u8> {
        let instances = self
            .instances
            .iter()
            .map(|(id, entrees)| (id.clone(), entrees.as_ref().clone()))
            .collect();
        serialiser(&instances, b"NOSM")
    }

    /// Relit des octets de [`MemoireService::vers_octets`]. Erreur : `MemoireCorrompue` pour des octets
    /// vides, tronqués, sans l'en-tête `NOSM`, de version 0 ou supérieure à celle connue (la raison cite
    /// la version lue), ou incohérents. Jamais de panique.
    ///
    /// ```no_run
    /// # fn exemple(octets: &[u8]) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _m = nos_services::memoire::MemoireService::depuis_octets(octets)?;
    /// # Ok(()) }
    /// ```
    pub fn depuis_octets(octets: &[u8]) -> Result<MemoireService, ErreurService> {
        let instances = deserialiser(octets, b"NOSM")?;
        let index_noeuds = Self::reconstruire_index(&instances);
        let index_listes = Self::reconstruire_index_listes(&instances);
        let index_ordres_origine = Self::reconstruire_index_ordres(&instances);
        Ok(MemoireService::depuis_tables(
            instances,
            index_noeuds,
            index_listes,
            index_ordres_origine,
        ))
    }

    fn depuis_tables(
        instances: BTreeMap<IdInstance, Vec<EntreeMemoire>>,
        index_noeuds: BTreeMap<CleNoeud, BTreeSet<IdInstance>>,
        index_listes: BTreeMap<CleListe, BTreeSet<IdInstance>>,
        index_ordres_origine: BTreeMap<CleListe, Vec<CheminDonnees>>,
    ) -> MemoireService {
        MemoireService {
            instances: instances.into_iter().fold(
                TablePartagee::nouvelle(),
                |mut table, (id, entrees)| {
                    table.insert(id, Arc::new(entrees));
                    table
                },
            ),
            index_noeuds: index_noeuds.into_iter().fold(
                TablePartagee::nouvelle(),
                |mut table, (cle, ids)| {
                    table.insert(cle, Arc::new(EnsemblePartage::depuis_ensemble(ids)));
                    table
                },
            ),
            index_listes: index_listes.into_iter().fold(
                TablePartagee::nouvelle(),
                |mut table, (cle, ids)| {
                    table.insert(cle, Arc::new(EnsemblePartage::depuis_ensemble(ids)));
                    table
                },
            ),
            index_ordres_origine: index_ordres_origine.into_iter().fold(
                TablePartagee::nouvelle(),
                |mut table, (cle, ordre)| {
                    table.insert(cle, Arc::new(ordre));
                    table
                },
            ),
        }
    }
}

impl MemoireService {
    /// Octets de l'annexe **d'une** instance : en-tête `NOSI` + version `u16` gros-boutiste (1), puis
    /// une charge libre qui contient le journal de l'instance et, pour chacun de ses nœuds, ce qu'il faut
    /// pour reconstruire le nœud (`preexistant`, valeur et position d'origine, sous-arbre supprimé).
    /// Chaque annexe est **autonome** : aucune annexe d'une autre instance n'est lue ni réécrite quand
    /// une instance change. Déterministe. Erreurs : `InstanceInconnue`, `LimiteDepassee { TailleMemoire }`
    /// (plus de 16 Mio).
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::memoire::MemoireService, i: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let octets = m.octets_instance(i)?;
    /// assert_eq!(&octets[..4], b"NOSI");
    /// # Ok(()) }
    /// ```
    pub fn octets_instance(&self, instance: &IdInstance) -> Result<Vec<u8>, ErreurService> {
        let entries =
            self.instances
                .get(instance)
                .ok_or_else(|| ErreurService::InstanceInconnue {
                    instance: instance.clone(),
                })?;
        let mut map = BTreeMap::new();
        map.insert(instance.clone(), entries.as_ref().clone());
        let bytes = serialiser(&map, b"NOSI");
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(ErreurService::LimiteDepassee {
                limite: crate::erreurs::LimiteTemplate::TailleMemoire,
            });
        }
        Ok(bytes)
    }

    /// Reconstruit la mémoire à partir des annexes de **toutes** les instances (au démarrage). Les
    /// compteurs et pointeurs arrière sont recalculés : pointeurs d'un nœud = instances dont l'annexe le
    /// cite ; `preexistant` et valeur d'origine = ceux que les annexes donnent (identiques par
    /// construction). Erreur : `MemoireCorrompue` (en-tête, version, troncature, annexes
    /// contradictoires, clé qui n'est pas l'instance de l'annexe). Jamais de panique.
    ///
    /// ```no_run
    /// # fn exemple(annexes: &[(nos_services::memoire::IdInstance, Vec<u8>)]) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _m = nos_services::memoire::MemoireService::depuis_annexes(annexes)?;
    /// # Ok(()) }
    /// ```
    pub fn depuis_annexes(
        annexes: &[(IdInstance, Vec<u8>)],
    ) -> Result<MemoireService, ErreurService> {
        let mut result = MemoireService::nouvelle();
        let mut origines = BTreeMap::<CleNoeud, (bool, Option<Valeur>)>::new();
        for (id, bytes) in annexes {
            if bytes.len() > 16 * 1024 * 1024 {
                return Err(ErreurService::LimiteDepassee {
                    limite: crate::erreurs::LimiteTemplate::TailleMemoire,
                });
            }
            let part = deserialiser(bytes, b"NOSI")?;
            if part.len() != 1 || !part.contains_key(id) || result.instances.contains_key(id) {
                return Err(corrompue("annexe contradictoire ou identifiant différent"));
            }
            let entries = part
                .get(id)
                .cloned()
                .ok_or_else(|| corrompue("annexe vide"))?;
            for entry in &entries {
                let key = (entry.equipement.clone(), entry.chemin.clone());
                if let Some((preexistant, origine)) = origines.get(&key)
                    && (*preexistant != entry.preexistant || *origine != entry.origine)
                {
                    return Err(corrompue("origines incompatibles pour un nœud partagé"));
                }
                origines
                    .entry(key)
                    .or_insert_with(|| (entry.preexistant, entry.origine.clone()));
            }
            result.instances.insert(id.clone(), Arc::new(entries));
        }
        let instances = result
            .instances
            .iter()
            .map(|(id, entries)| (id.clone(), entries.as_ref().clone()))
            .collect();
        let index_noeuds = Self::reconstruire_index(&instances);
        let index_listes = Self::reconstruire_index_listes(&instances);
        let index_ordres_origine = Self::reconstruire_index_ordres(&instances);
        Ok(Self::depuis_tables(
            instances,
            index_noeuds,
            index_listes,
            index_ordres_origine,
        ))
    }
}

impl Default for MemoireService {
    /// Mémoire vide.
    fn default() -> MemoireService {
        MemoireService::nouvelle()
    }
}

/// Préfixe de la clé de l'annexe de **mémoire** d'une instance : la clé est ce préfixe suivi du texte
/// de l'`IdInstance`. La validité de la clé est contrôlée par le magasin (`valider_cle_annexe`, WP325).
pub const PREFIXE_ANNEXE_MEMOIRE: &str = "service_memoire/";

/// Préfixe de la clé de l'annexe de **données de service** d'une instance (le XML de ses données).
pub const PREFIXE_ANNEXE_DONNEES: &str = "service_donnees/";

/// Une annexe de transaction : une clé et des octets opaques (WP325).
///
/// ```
/// use nos_services::memoire::AnnexeMemoire;
///
/// let a = AnnexeMemoire { cle: "service_memoire/x".to_owned(), octets: vec![1, 2] };
/// assert_eq!(a.octets.len(), 2);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct AnnexeMemoire {
    /// Clé de l'annexe.
    pub cle: String,
    /// Octets.
    pub octets: Vec<u8>,
}

impl std::fmt::Debug for AnnexeMemoire {
    /// Clé et taille.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "AnnexeMemoire({}, {} octets)",
            self.cle,
            self.octets.len()
        )
    }
}

/// Ce que `CycleServices::appliquer` fait écrire dans le commit final : pour **chaque instance touchée
/// par l'opération** (et elles seules), deux annexes (mémoire, données de service) ; pour chaque
/// instance supprimée, deux retraits. Le coût d'une opération ne dépend donc ni du nombre d'instances
/// ni du nombre d'équipements.
///
/// ```
/// use nos_services::memoire::AnnexesService;
///
/// assert!(AnnexesService::default().est_vide());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AnnexesService {
    /// Annexes à écrire, triées par clé.
    pub ecritures: Vec<AnnexeMemoire>,
    /// Clés à retirer, triées.
    pub retraits: Vec<String>,
}

impl AnnexesService {
    /// `true` si rien à écrire ni à retirer. Fonction écrite.
    pub fn est_vide(&self) -> bool {
        self.ecritures.is_empty() && self.retraits.is_empty()
    }
}

/// Annexes d'un plan : pour chaque instance `Creer` ou `Modifier` de `plan.operations()` l'annexe de
/// mémoire (`PREFIXE_ANNEXE_MEMOIRE` + instance, `octets_instance`) et l'annexe de données
/// (`PREFIXE_ANNEXE_DONNEES` + instance, le XML de `plan.donnees_instances()`) ; pour chaque
/// `Supprimer`, les deux retraits. Les deux annexes d'une instance sont écrites dans le **même**
/// commit atomique. Erreurs : `LimiteDepassee { TailleMemoire }`, `InstanceInconnue`.
///
/// ```no_run
/// # fn exemple(plan: &nos_services::cycle::PlanService) -> Result<(), nos_services::erreurs::ErreurService> {
/// let annexes = nos_services::memoire::annexes_du_plan(plan)?;
/// println!("{}", annexes.ecritures.len());
/// # Ok(()) }
/// ```
pub fn annexes_du_plan(plan: &PlanService) -> Result<AnnexesService, ErreurService> {
    let mut ecritures = BTreeMap::<String, Vec<u8>>::new();
    let mut retraits = BTreeSet::new();
    for operation in plan.operations() {
        let instance = operation.instance();
        let suffixe = instance.texte();
        match operation {
            crate::cycle::OperationService::Creer { .. }
            | crate::cycle::OperationService::Modifier { .. } => {
                let memoire = plan.memoire_apres().octets_instance(instance)?;
                let donnees = plan.donnees_instances().get(instance).ok_or_else(|| {
                    ErreurService::InstanceInconnue {
                        instance: instance.clone(),
                    }
                })?;
                ecritures.insert(format!("{PREFIXE_ANNEXE_MEMOIRE}{suffixe}"), memoire);
                ecritures.insert(
                    format!("{PREFIXE_ANNEXE_DONNEES}{suffixe}"),
                    donnees.as_bytes().to_vec(),
                );
            }
            crate::cycle::OperationService::Supprimer { .. } => {
                retraits.insert(format!("{PREFIXE_ANNEXE_MEMOIRE}{suffixe}"));
                retraits.insert(format!("{PREFIXE_ANNEXE_DONNEES}{suffixe}"));
            }
        }
    }
    Ok(AnnexesService {
        ecritures: ecritures
            .into_iter()
            .map(|(cle, octets)| AnnexeMemoire { cle, octets })
            .collect(),
        retraits: retraits.into_iter().collect(),
    })
}

/// Versions vues par `calculer` : numéro du commit du magasin qui a écrit la copie de chaque équipement
/// lu, et celui de chaque annexe de mémoire lue (`None` : annexe absente). `appliquer` les fait vérifier
/// sous les verrous (décision B2).
///
/// ```
/// use nos_services::memoire::FraicheurService;
///
/// assert!(FraicheurService::default().copies.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FraicheurService {
    /// Équipement -> numéro du commit de sa copie gardée.
    pub copies: BTreeMap<String, NumeroCommit>,
    /// Clé d'annexe de mémoire -> numéro du commit qui l'a écrite (`None` : absente).
    pub annexes: BTreeMap<String, Option<NumeroCommit>>,
}

/// Ce que `StockageMemoire::charger` rend au démarrage.
///
/// ```
/// use nos_services::memoire::ChargementService;
///
/// let c = ChargementService::default();
/// assert!(c.donnees.is_empty());
/// ```
#[derive(Debug, Clone, Default)]
pub struct ChargementService {
    /// Mémoire reconstruite par `MemoireService::depuis_annexes`.
    pub memoire: MemoireService,
    /// XML des données de chaque instance (annexes de données), pour reconstruire la vue de données
    /// `donnees` après un redémarrage (règle du §5.3).
    pub donnees: BTreeMap<IdInstance, String>,
    /// Versions des annexes lues.
    pub fraicheur: FraicheurService,
}

/// Où vivent la mémoire et les données de service. Réalisé par `nos-server` (WP323) au-dessus du magasin.
///
/// Les futures sont `Send` (même règle que `Moteur`).
///
/// ```no_run
/// use nos_services::memoire::StockageMemoire;
///
/// # async fn exemple<S: StockageMemoire>(s: &S) -> Result<(), nos_services::erreurs::ErreurService> {
/// let chargement = s.charger().await?;
/// println!("{}", chargement.memoire.instances().len());
/// # Ok(()) }
/// ```
pub trait StockageMemoire: Send + Sync {
    /// Charge au démarrage toutes les annexes (`service_memoire/*`, `service_donnees/*`) ; vide si
    /// aucune. Erreurs : `StockageMemoire`, `MemoireCorrompue`.
    fn charger(&self) -> impl Future<Output = Result<ChargementService, ErreurService>> + Send;

    /// Prépare les annexes de la transaction `transaction` pour `plan` (en pratique `annexes_du_plan`).
    /// **N'écrit rien de durable** : l'écriture est celle du commit final de la transaction. Un refus
    /// (`StockageMemoire`) est rendu **avant** toute connexion, donc rien n'est touché.
    fn enregistrer(
        &self,
        plan: &PlanService,
        transaction: &IdTransaction,
    ) -> impl Future<Output = Result<AnnexesService, ErreurService>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::template::OperationTemplate;
    use crate::template::evaluation::{EffetEquipement, Effets};
    use nos_data::chemin::CheminDonnees;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};
    use std::sync::Arc;

    fn schema_test() -> Arc<nos_yang::contexte::ContexteYang> {
        let yang = r#"module memoire-test { yang-version 1.1; namespace "urn:memoire:test"; prefix mt;
            list regle { key seq; ordered-by user; leaf seq { type uint32; } leaf action { type string; } }
        }"#;
        Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de test invalide : {e}")),
        )
    }

    fn chemin_test(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).unwrap_or_else(|e| panic!("chemin de test invalide : {e}"))
    }

    fn effet_test(
        chemin: &str,
        valeur: Option<Valeur>,
    ) -> crate::template::evaluation::EffetEquipement {
        EffetEquipement {
            equipement: "r1".to_owned(),
            chemin: chemin_test(chemin),
            operation: OperationTemplate::Fusion,
            valeur,
            insertion: None,
        }
    }

    #[cfg(not(debug_assertions))]
    fn mesurer_enregistrement_apres_population(
        instances: usize,
    ) -> (std::time::Duration, std::time::Duration) {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        for seq in 1..=5 {
            arbre
                .creer(&chemin_test(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("création de l'entrée du jeu de mesure");
        }
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let debut_population = std::time::Instant::now();
        for n in 0..instances {
            let id = IdInstance::depuis_chemin(&chemin_test(&format!("/service:x[id='{n}']")));
            let effets = (1..=5)
                .map(|seq| {
                    effet_test(
                        &format!("/memoire-test:regle[seq='{seq}']/action"),
                        Some(Valeur::Chaine(format!("valeur-{n}-{seq}"))),
                    )
                })
                .collect();
            memoire
                .enregistrer(&id, &mut configs, &Effets::nouveau(effets))
                .expect("enregistrement de l'instance du jeu de mesure");
        }
        let duree_population = debut_population.elapsed();
        let id = IdInstance::depuis_chemin(&chemin_test(&format!("/service:x[id='{instances}']")));
        let effets = (1..=5)
            .map(|seq| {
                effet_test(
                    &format!("/memoire-test:regle[seq='{seq}']/action"),
                    Some(Valeur::Chaine(format!("derniere-{seq}"))),
                )
            })
            .collect();
        assert_eq!(
            memoire.clone(),
            memoire,
            "une copie doit être égale à sa source"
        );
        let debut = std::time::Instant::now();
        let mut copie = memoire.clone();
        copie
            .enregistrer(&id, &mut configs, &Effets::nouveau(effets))
            .expect("enregistrement de mesure");
        let duree = debut.elapsed();
        assert!(
            copie.contient(&id),
            "l'écriture doit apparaître dans la copie"
        );
        assert!(!memoire.contient(&id), "la source doit rester inchangée");
        (duree, duree_population)
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn cout_enregistrer_ne_croit_pas_avec_le_nombre_d_instances() {
        let (petite, lot_petit) = mesurer_enregistrement_apres_population(1_000);
        let (grande, lot_grand) = mesurer_enregistrement_apres_population(20_000);
        let ratio = grande.as_secs_f64() / petite.as_secs_f64().max(f64::MIN_POSITIVE);
        println!(
            "MESURE WP315 clone+enregistrer: lot population 1000 = {lot_petit:?}; lot population 20000 = {lot_grand:?}; après 1000 = {petite:?}; après 20000 = {grande:?}; ratio = {ratio:.3}"
        );
        // Mémoire partagée : 20 fois plus d'instances ne doit pas rendre clone + enregistrer
        // nettement plus lent (mesuré à 0,4-0,5 en release ; borne large pour le mode debug).
        assert!(
            ratio < 5.0,
            "clone + enregistrer croît avec le nombre d'instances : ratio {ratio:.3}"
        );
    }

    fn octets_compteur_hostile(type_compteur: u8) -> Vec<u8> {
        let mut w = Ecrivain(Vec::new());
        w.0.extend_from_slice(b"NOSM");
        w.0.extend_from_slice(&1u16.to_be_bytes());
        w.u32(if type_compteur == 0 { 0xFFFF_FFFF } else { 1 });
        if type_compteur == 0 {
            return w.0;
        }
        w.chaine("/service:x[id='1']");
        w.u32(if type_compteur == 1 { 0xFFFF_FFFF } else { 1 });
        if type_compteur == 1 {
            return w.0;
        }
        w.chaine("r1");
        w.chaine("/memoire-test:regle[seq='1']");
        w.u8(0);
        w.valeur(None);
        w.valeur(None);
        w.u8(0);
        w.position(None);
        w.position(None);
        w.u32(if type_compteur == 2 { 0xFFFF_FFFF } else { 0 });
        if type_compteur == 2 {
            return w.0;
        }
        w.u8(1);
        w.u32(0xFFFF_FFFF);
        w.0
    }

    #[test]
    fn compteur_instances_hostile_est_refuse() {
        assert!(matches!(
            MemoireService::depuis_octets(&octets_compteur_hostile(0)),
            Err(ErreurService::MemoireCorrompue { .. })
        ));
    }

    #[test]
    fn compteur_entrees_hostile_est_refuse() {
        assert!(matches!(
            MemoireService::depuis_octets(&octets_compteur_hostile(1)),
            Err(ErreurService::MemoireCorrompue { .. })
        ));
    }

    #[test]
    fn compteur_freres_hostile_est_refuse() {
        assert!(matches!(
            MemoireService::depuis_octets(&octets_compteur_hostile(2)),
            Err(ErreurService::MemoireCorrompue { .. })
        ));
    }

    #[test]
    fn compteur_noeuds_supprimes_hostile_est_refuse() {
        assert!(matches!(
            MemoireService::depuis_octets(&octets_compteur_hostile(3)),
            Err(ErreurService::MemoireCorrompue { .. })
        ));
    }

    #[test]
    fn position_avant_reference_absente_est_une_erreur() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        let cible = chemin_test("/memoire-test:regle[seq='2']");
        arbre.creer(&cible).expect("créer la cible");
        let reference = chemin_test("/memoire-test:regle[seq='9']")
            .derniere_etape()
            .cloned()
            .expect("étape de référence");
        let mut effet = effet_test("/memoire-test:regle[seq='2']", None);
        effet.insertion = Some(PositionInsertion::Avant(reference));
        assert!(matches!(
            appliquer_effet(&mut arbre, &effet),
            Err(ErreurService::Donnees(e))
                if matches!(*e, nos_data::erreurs::ErreurDonnees::InstanceManquante { .. })
        ));
    }

    #[test]
    fn compteur_hostile_est_aussi_refuse_dans_une_annexe() {
        let id = IdInstance::depuis_chemin(&chemin_test("/service:x[id='1']"));
        let mut octets = octets_compteur_hostile(0);
        octets[..4].copy_from_slice(b"NOSI");
        assert!(matches!(
            MemoireService::depuis_annexes(&[(id, octets)]),
            Err(ErreurService::MemoireCorrompue { .. })
        ));
    }

    #[test]
    fn memoire_vide_a_un_aller_retour_stable() {
        let vide = MemoireService::nouvelle();
        let octets = vide.vers_octets();
        assert_eq!(&octets[..4], b"NOSM");
        assert!(MemoireService::depuis_octets(&octets).is_ok_and(|m| m.vers_octets() == octets));
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn octets_arbitraires_sont_refuses_sans_panique() {
        let octets: Vec<u8> = (0..=u8::MAX).collect();
        assert!(matches!(
            MemoireService::depuis_octets(&octets),
            Err(ErreurService::MemoireCorrompue { .. })
        ));
        assert!(matches!(
            MemoireService::depuis_octets(&[]),
            Err(ErreurService::MemoireCorrompue { .. })
        ));
    }

    #[test]
    fn index_et_journal_restituent_une_ecriture_sans_difference_nette() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        let liste = chemin_test("/memoire-test:regle[seq='1']");
        arbre.creer(&liste).expect("créer la liste");
        let action = chemin_test("/memoire-test:regle[seq='1']/action");
        arbre
            .definir_feuille(&action, Valeur::Chaine("initiale".to_owned()))
            .expect("poser la valeur d'origine");
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let id = IdInstance::depuis_chemin(&chemin_test("/service:x[id='journal']"));
        memoire
            .enregistrer(
                &id,
                &mut configs,
                &Effets::nouveau(vec![effet_test(
                    "/memoire-test:regle[seq='1']/action",
                    Some(Valeur::Chaine("initiale".to_owned())),
                )]),
            )
            .expect("enregistrer l'écriture identique à l'origine");

        assert!(
            memoire
                .modifications(&id)
                .expect("modifications")
                .is_empty()
        );
        assert_eq!(
            memoire.equipements_instance(&id).expect("équipements"),
            BTreeSet::from(["r1".to_owned()])
        );
        assert_eq!(
            memoire
                .journal_valeurs_ecrites(&id, "r1", &action)
                .expect("journal"),
            vec![Some(Valeur::Chaine("initiale".to_owned()))]
        );
        assert_eq!(
            memoire.instances_ecrivaines("r1", &action),
            BTreeSet::from([id.clone()])
        );
        assert_eq!(
            memoire.pointeurs_arriere("r1", &action),
            BTreeSet::from([id])
        );
    }

    #[test]
    fn ordre_partage_restitue_apres_inverses_en_ordre_decroissant() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        for seq in [2, 4] {
            arbre
                .creer(&chemin_test(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("créer la liste d'origine");
        }
        let initial = arbre.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let ids = [0, 1, 2]
            .map(|n| IdInstance::depuis_chemin(&chemin_test(&format!("/service:x[id='{n}']"))));
        let mut e0 = effet_test("/memoire-test:regle[seq='2']", None);
        e0.insertion = Some(PositionInsertion::Dernier);
        memoire
            .enregistrer(&ids[0], &mut configs, &Effets::nouveau(vec![e0]))
            .expect("déplacer l'entrée d'origine");
        memoire
            .enregistrer(
                &ids[1],
                &mut configs,
                &Effets::nouveau(vec![effet_test("/memoire-test:regle[seq='3']", None)]),
            )
            .expect("créer une entrée supplémentaire");
        let mut e2 = effet_test("/memoire-test:regle[seq='4']", None);
        e2.insertion = Some(PositionInsertion::Premier);
        memoire
            .enregistrer(
                &ids[2],
                &mut configs,
                &Effets::nouveau(vec![
                    e2,
                    effet_test(
                        "/memoire-test:regle[seq='4']/action",
                        Some(Valeur::Chaine("x".to_owned())),
                    ),
                ]),
            )
            .expect("réappliquer une position et écrire une feuille");
        for id in [&ids[2], &ids[1], &ids[0]] {
            memoire
                .inverse(id, &mut configs)
                .expect("inverse en ordre décroissant");
        }
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn deux_instances_sur_une_entree_ordonnee_restaurent_la_feuille() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        arbre
            .creer(&chemin_test("/memoire-test:regle[seq='2']"))
            .expect("création initiale");
        arbre
            .creer(&chemin_test("/memoire-test:regle[seq='3']"))
            .expect("création initiale");
        let initial = arbre.clone();
        assert!(position_noeud(&arbre, &chemin_test("/memoire-test:regle[seq='2']")).is_some());
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let i1 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='1']"));
        let i2 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='2']"));
        memoire
            .enregistrer(
                &i1,
                &mut configs,
                &Effets::nouveau(vec![effet_test("/memoire-test:regle[seq='3']", None)]),
            )
            .expect("enregistrer première instance");
        memoire
            .enregistrer(
                &i2,
                &mut configs,
                &Effets::nouveau(vec![effet_test(
                    "/memoire-test:regle[seq='3']/action",
                    Some(Valeur::Chaine("x".to_owned())),
                )]),
            )
            .expect("enregistrer seconde instance");
        let action = memoire
            .instances
            .get(&i2)
            .expect("seconde instance présente")
            .iter()
            .find(|e| e.chemin == chemin_test("/memoire-test:regle[seq='3']/action"))
            .expect("entrée action");
        assert!(!action.preexistant);
        memoire
            .inverse(&i2, &mut configs)
            .expect("inverse seconde instance");
        assert!(
            configs["r1"]
                .obtenir(&chemin_test("/memoire-test:regle[seq='3']/action"))
                .is_none()
        );
        memoire
            .inverse(&i1, &mut configs)
            .expect("inverse première instance");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn deplacement_d_une_entree_restitue_l_ordre_initial() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        arbre
            .creer(&chemin_test("/memoire-test:regle[seq='4']"))
            .expect("création initiale");
        arbre
            .creer(&chemin_test("/memoire-test:regle[seq='2']"))
            .expect("création initiale");
        let initial = arbre.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let id = IdInstance::depuis_chemin(&chemin_test("/service:x[id='1']"));
        let mut effet = effet_test("/memoire-test:regle[seq='2']", None);
        effet.insertion = Some(PositionInsertion::Premier);
        let avant_position = position_noeud(&initial, &effet.chemin);
        let mut apres = initial.clone();
        appliquer_effet(&mut apres, &effet).expect("appliquer le déplacement");
        let apres_position = position_noeud(&apres, &effet.chemin);
        assert_ne!(
            avant_position, apres_position,
            "{avant_position:?} / {apres_position:?}"
        );
        memoire
            .enregistrer(&id, &mut configs, &Effets::nouveau(vec![effet]))
            .expect("enregistrer le déplacement");
        let ordre = &memoire.instances.get(&id).expect("instance présente")[0].ordre_freres_origine;
        assert_eq!(
            ordre,
            &vec![
                chemin_test("/memoire-test:regle[seq='4']"),
                chemin_test("/memoire-test:regle[seq='2']")
            ]
        );
        memoire
            .inverse(&id, &mut configs)
            .expect("inverse le déplacement");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn deux_deplacements_d_entrees_distinctes_gardent_l_ordre_origine() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        for seq in [1, 2] {
            arbre
                .creer(&chemin_test(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("création initiale");
        }
        let initial = arbre.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let i1 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='1']"));
        let i2 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='2']"));
        let mut e1 = effet_test("/memoire-test:regle[seq='2']", None);
        e1.insertion = Some(PositionInsertion::Premier);
        memoire
            .enregistrer(&i1, &mut configs, &Effets::nouveau(vec![e1]))
            .expect("enregistrer premier déplacement");
        let mut e2 = effet_test("/memoire-test:regle[seq='1']", None);
        e2.insertion = Some(PositionInsertion::Premier);
        memoire
            .enregistrer(&i2, &mut configs, &Effets::nouveau(vec![e2]))
            .expect("enregistrer second déplacement");
        assert_eq!(
            memoire.instances.get(&i1).expect("instance I1 présente")[0].ordre_freres_origine,
            memoire.instances.get(&i2).expect("instance I2 présente")[0].ordre_freres_origine
        );
        memoire
            .inverse(&i1, &mut configs)
            .expect("inverse première instance");
        memoire
            .inverse(&i2, &mut configs)
            .expect("inverse seconde instance");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn ordre_restitue_apres_retrait_hors_pile_d_une_entree_partagee() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        for seq in [2, 4] {
            arbre
                .creer(&chemin_test(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("création initiale");
        }
        let initial = arbre.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let i0 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='0']"));
        let i1 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='1']"));
        let i2 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='2']"));

        let mut premier = effet_test("/memoire-test:regle[seq='2']", None);
        premier.insertion = Some(PositionInsertion::Dernier);
        memoire
            .enregistrer(
                &i0,
                &mut configs,
                &Effets::nouveau(vec![
                    premier,
                    effet_test(
                        "/memoire-test:regle[seq='2']/action",
                        Some(Valeur::Chaine("a".to_owned())),
                    ),
                ]),
            )
            .expect("enregistrer première instance");
        memoire
            .enregistrer(&i1, &mut configs, &Effets::nouveau(Vec::new()))
            .expect("enregistrer instance vide");
        let mut troisieme = effet_test("/memoire-test:regle[seq='2']", None);
        troisieme.insertion = Some(PositionInsertion::Premier);
        memoire
            .enregistrer(&i2, &mut configs, &Effets::nouveau(vec![troisieme]))
            .expect("enregistrer troisième instance");

        let entree = chemin_test("/memoire-test:regle[seq='2']");
        let action = chemin_test("/memoire-test:regle[seq='2']/action");
        assert_eq!(memoire.compteur("r1", &entree), Some(3));
        assert_eq!(memoire.compteur("r1", &action), Some(2));
        memoire
            .inverse(&i0, &mut configs)
            .expect("inverse première instance");
        assert_eq!(memoire.compteur("r1", &entree), Some(2));
        assert_eq!(memoire.compteur("r1", &action), Some(1));
        memoire
            .inverse(&i1, &mut configs)
            .expect("inverse instance vide");
        assert_eq!(memoire.compteur("r1", &entree), Some(2));
        memoire
            .inverse(&i2, &mut configs)
            .expect("inverse dernière instance");
        assert_eq!(memoire.compteur("r1", &entree), None);
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    // exigence: NSO-TEMPLATE-ORDRE-02, BRIEF-SIG-1
    #[test]
    fn ordre_liste_user_restitue_apres_inverses_du_cas_proptest() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        for seq in [2, 4] {
            arbre
                .creer(&chemin_test(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("création initiale");
        }
        let initial = arbre.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let ids = (0..4)
            .map(|n| IdInstance::depuis_chemin(&chemin_test(&format!("/service:x[id='{n}']"))))
            .collect::<Vec<_>>();

        let mut seq2 = effet_test("/memoire-test:regle[seq='2']", None);
        seq2.insertion = Some(PositionInsertion::Dernier);
        memoire
            .enregistrer(&ids[0], &mut configs, &Effets::nouveau(vec![seq2]))
            .expect("instance 0 déplace la règle 2 en queue");
        let seq3 = effet_test("/memoire-test:regle[seq='3']", None);
        memoire
            .enregistrer(&ids[1], &mut configs, &Effets::nouveau(vec![seq3]))
            .expect("instance 1 crée la règle 3");
        memoire
            .enregistrer(&ids[2], &mut configs, &Effets::nouveau(Vec::new()))
            .expect("instance 2 sans règle");
        let mut seq4 = effet_test("/memoire-test:regle[seq='4']", None);
        seq4.insertion = Some(PositionInsertion::Premier);
        memoire
            .enregistrer(&ids[3], &mut configs, &Effets::nouveau(vec![seq4]))
            .expect("instance 3 remet la règle 4 en tête");

        let cles: [u32; 5] = [
            749_115_782,
            2_116_876_601,
            2_165_707_115,
            1_689_677_792,
            3_550_014_260,
        ];
        let mut ordre = (0..ids.len()).collect::<Vec<_>>();
        ordre.sort_by_key(|index| (cles[*index], *index));
        assert_eq!(ordre, vec![0, 3, 1, 2]);
        for index in ordre {
            memoire
                .inverse(&ids[index], &mut configs)
                .expect("inverse dans l'ordre des clés réduites");
        }
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    // exigence: NSO-TEMPLATE-ORDRE-02, BRIEF-SIG-1
    #[test]
    fn nouvelle_entree_herite_l_ordre_a_restituer_de_sa_liste() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        for seq in [3, 4, 1] {
            arbre
                .creer(&chemin_test(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("création initiale");
        }
        let initial = arbre.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let ids = (0..5)
            .map(|n| IdInstance::depuis_chemin(&chemin_test(&format!("/service:x[id='{n}']"))))
            .collect::<Vec<_>>();

        let mut sans_creation = effet_test("/memoire-test:regle[seq='1']", None);
        sans_creation.operation = OperationTemplate::SansCreation;
        memoire
            .enregistrer(&ids[0], &mut configs, &Effets::nouveau(vec![sans_creation]))
            .expect("enregistrer l'effet sans création");
        memoire
            .enregistrer(&ids[1], &mut configs, &Effets::nouveau(Vec::new()))
            .expect("instance vide");
        let mut deplacement = effet_test("/memoire-test:regle[seq='1']", None);
        deplacement.insertion = Some(PositionInsertion::Premier);
        memoire
            .enregistrer(&ids[2], &mut configs, &Effets::nouveau(vec![deplacement]))
            .expect("déplacer l'entrée préexistante en tête");
        memoire
            .enregistrer(&ids[3], &mut configs, &Effets::nouveau(Vec::new()))
            .expect("instance vide");
        memoire
            .enregistrer(
                &ids[4],
                &mut configs,
                &Effets::nouveau(vec![effet_test("/memoire-test:regle[seq='5']", None)]),
            )
            .expect("créer une entrée sur la liste dont l'ordre doit être restauré");

        for index in [2, 3, 1, 0, 4] {
            memoire
                .inverse(&ids[index], &mut configs)
                .expect("inverse dans l'ordre réduit du cas proptest");
        }
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn entree_deplacee_et_feuille_enfant_partagee_restaurent_ordre_et_valeur() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        for seq in [2, 4] {
            arbre
                .creer(&chemin_test(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("création initiale");
        }
        let initial = arbre.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let deplaceuse = IdInstance::depuis_chemin(&chemin_test("/service:x[id='1']"));
        let redactrice = IdInstance::depuis_chemin(&chemin_test("/service:x[id='2']"));
        let entree = chemin_test("/memoire-test:regle[seq='2']");

        let mut deplacement = effet_test("/memoire-test:regle[seq='2']", None);
        deplacement.insertion = Some(PositionInsertion::Dernier);
        memoire
            .enregistrer(
                &deplaceuse,
                &mut configs,
                &Effets::nouveau(vec![deplacement]),
            )
            .expect("déplacer l'entrée");
        let position_apres_deplacement = position_noeud(&configs["r1"], &entree);
        memoire
            .enregistrer(
                &redactrice,
                &mut configs,
                &Effets::nouveau(vec![effet_test(
                    "/memoire-test:regle[seq='2']/action",
                    Some(Valeur::Chaine("x".to_owned())),
                )]),
            )
            .expect("écrire la feuille enfant");

        assert_eq!(memoire.compteur("r1", &entree), Some(3));
        memoire
            .inverse(&deplaceuse, &mut configs)
            .expect("retirer l'instance déplacée hors pile");
        assert_eq!(memoire.compteur("r1", &entree), Some(2));
        assert_eq!(
            position_noeud(&configs["r1"], &entree),
            position_apres_deplacement
        );
        assert_eq!(
            configs["r1"]
                .obtenir(&chemin_test("/memoire-test:regle[seq='2']/action"))
                .and_then(|vue| vue.valeur().cloned()),
            Some(Valeur::Chaine("x".to_owned()))
        );
        memoire
            .inverse(&redactrice, &mut configs)
            .expect("retirer l'instance qui écrit la feuille");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn ordre_restitue_apres_retrait_d_une_entree_nouvelle_deplacee() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        for seq in [2, 4] {
            arbre
                .creer(&chemin_test(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("création initiale");
        }
        let initial = arbre.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let i0 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='0']"));
        let i1 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='1']"));

        let mut creer = effet_test("/memoire-test:regle[seq='3']", None);
        creer.insertion = Some(PositionInsertion::Dernier);
        memoire
            .enregistrer(&i0, &mut configs, &Effets::nouveau(vec![creer]))
            .expect("créer l'entrée nouvelle");
        let mut deplacer = effet_test("/memoire-test:regle[seq='3']", None);
        deplacer.insertion = Some(PositionInsertion::Premier);
        memoire
            .enregistrer(
                &i1,
                &mut configs,
                &Effets::nouveau(vec![
                    effet_test("/memoire-test:regle[seq='4']", None),
                    deplacer,
                ]),
            )
            .expect("déplacer l'entrée nouvelle");

        memoire
            .inverse(&i1, &mut configs)
            .expect("retirer l'instance déplacée");
        memoire
            .inverse(&i0, &mut configs)
            .expect("retirer l'instance créatrice");
        assert_eq!(configs.get("r1"), Some(&initial));
    }

    #[test]
    fn feuille_enfant_garde_la_derniere_valeur_tant_qu_un_pointeur_reste() {
        let mut arbre = ArbreDonnees::nouveau(schema_test());
        for seq in [2, 4] {
            arbre
                .creer(&chemin_test(&format!("/memoire-test:regle[seq='{seq}']")))
                .expect("création initiale");
        }
        let initial = arbre.clone();
        let mut configs = BTreeMap::from([("r1".to_owned(), arbre)]);
        let mut memoire = MemoireService::nouvelle();
        let i1 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='1']"));
        let i2 = IdInstance::depuis_chemin(&chemin_test("/service:x[id='2']"));
        let action = chemin_test("/memoire-test:regle[seq='2']/action");

        memoire
            .enregistrer(
                &i1,
                &mut configs,
                &Effets::nouveau(vec![effet_test(
                    "/memoire-test:regle[seq='2']/action",
                    Some(Valeur::Chaine("1400".to_owned())),
                )]),
            )
            .expect("écrire la première valeur");
        memoire
            .enregistrer(
                &i2,
                &mut configs,
                &Effets::nouveau(vec![effet_test(
                    "/memoire-test:regle[seq='2']/action",
                    Some(Valeur::Chaine("9000".to_owned())),
                )]),
            )
            .expect("écrire la valeur de la seconde instance");

        memoire.inverse(&i2, &mut configs).expect("inverse I2");
        assert_eq!(
            configs["r1"]
                .obtenir(&action)
                .and_then(|vue| vue.valeur().cloned()),
            Some(Valeur::Chaine("9000".to_owned()))
        );
        memoire.inverse(&i1, &mut configs).expect("inverse I1");
        assert_eq!(configs.get("r1"), Some(&initial));
    }
}
