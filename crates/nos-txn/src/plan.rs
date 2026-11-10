//! Plan annoncé d'une transaction (contrat de WP106, réalisation WP123).
//!
//! Le plan joue le rôle du `commit dry-run outformat native` de NSO (`NSO-TXN-DRYRUN-01` à
//! `NSO-TXN-DRYRUN-04`) : il dit ce qui sera envoyé à **un** équipement, sans rien envoyer. C'est
//! aussi la preuve du premier apport « signature » : les octets de [`Plan::charge`] sont **produits
//! une seule fois**, au calcul, et [`appliquer_plan`](crate::application::appliquer_plan) les place
//! tels quels dans `<config>` (`BRIEF-SIG-1`).
//!
//! # Calcul ([`calculer_plan`], fonction pure)
//!
//! 1. `valider(voulue, Portee::Config)` : refus → [`ErreurTxn::ValidationRefusee`], aucun plan ;
//! 2. normalisation des deux arbres **comme `nos_devices::ecarts::comparer`** selon
//!    `reglages.mode_defauts` : `forme_reduite` pour `Reduire`, `RapporterTout` et
//!    `RapporterToutMarque` ; `forme_explicite` pour `Explicite` (sinon une feuille posée
//!    explicitement à sa valeur par défaut ne serait jamais envoyée) ;
//! 3. `difference = diff(norm(A), norm(B))` (erreur de schémas : [`ErreurTxn::Donnees`]) ;
//! 4. `edition_envoyee = difference.en_edition(reglages.suppression)` ;
//! 5. `charge = encoder_edition_xml(&edition_envoyee, &OptionsEncodage::default())` en octets (compact,
//!    sans enveloppe : exactement le contenu de `<config>`) ; l'erreur d'encodage est propagée
//!    ([`ErreurTxn::Donnees`]) ;
//! 6. `etapes` selon les réglages (tableau ci-dessous) ;
//! 7. `empreinte` ([`EmpreintePlan`]).
//!
//! **Plan vide** : `difference.est_vide()`, c'est-à-dire `norm(A) == norm(B)`. Alors `etapes` et
//! `charge` sont vides, `edition_envoyee` est une édition vide, `empreinte` est quand même calculée
//! (sur des étapes et une charge vides). La validation de B (étape 1) a lieu aussi pour un plan vide.
//! Raccourci permis, de sortie identique : si `base.arbre == voulue` (comparaison `O(n)`, qui ignore
//! les marques), le plan est vide sans normaliser (la validation reste faite).
//!
//! # Étapes selon les réglages effectifs
//!
//! | `reglages.cible` | `verrouiller` | `valider` | Étapes, dans l'ordre |
//! |---|---|---|---|
//! | `Candidate` | oui | oui | `Verrouiller(C)`, `Editer(C)`, `Valider(C)`, `ValiderCandidat`, `Deverrouiller(C)` |
//! | `Candidate` | oui | non | `Verrouiller(C)`, `Editer(C)`, `ValiderCandidat`, `Deverrouiller(C)` |
//! | `Candidate` | non | oui | `Editer(C)`, `Valider(C)`, `ValiderCandidat` |
//! | `Candidate` | non | non | `Editer(C)`, `ValiderCandidat` |
//! | `Running` | oui | (ignoré) | `Verrouiller(R)`, `Editer(R)`, `Deverrouiller(R)` |
//! | `Running` | non | (ignoré) | `Editer(R)` |
//!
//! `valider` vaut « le profil le veut **et** `:validate` est annoncée » (calculé par
//! `ReglagesEffectifs`). Aucune étape `Valider` en cible `Running` en J1. Une cible autre que
//! `Running` ou `Candidate` est refusée : [`ErreurTxn::Equipement`] (`ProfilIncompatible`). Un profil
//! incompatible avec les capacités est refusé plus tôt, par `reglages_effectifs` (WP104).
//!
//! # Empreinte ([`EmpreintePlan`])
//!
//! SHA-256 (FIPS 180-4, écrit dans `nos-txn`, aucune dépendance nouvelle) de la suite d'octets :
//! `"nos-txn-plan-v1"` (15 octets ASCII), puis `lp(équipement)`, `version_base` (`u64` petit-boutiste),
//! `lp(cible.nom())`, `lp(operation_defaut.nom_xml())`, nombre d'étapes (`u32` petit-boutiste), pour
//! chaque étape un octet de genre (1 `Verrouiller`, 2 `Editer`, 3 `Valider`, 4 `ValiderCandidat`,
//! 5 `Deverrouiller`) suivi de `lp(datastore.nom())` sauf pour le genre 4, puis `lp(charge)`, où
//! `lp(x)` est la longueur de `x` en `u32` petit-boutiste suivie de ses octets. L'identifiant de
//! transaction n'en fait pas partie. Mêmes entrées, même empreinte, sur toutes les machines et d'un
//! processus à l'autre (aucun hachage aléatoire de `std`).

use std::fmt;
use std::str::FromStr;

use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::diff::Difference;
use nos_data::fusion::{Edition, OperationParDefaut};
use nos_devices::inventaire::Inventaire;
use nos_store::moteur::{ConfigStockee, IdEquipement, Magasin, NumeroCommit};
use nos_yang::contexte::ContexteYang;
use std::sync::Arc;

use nos_connect::profil::ReglagesEffectifs;

use crate::erreurs::ErreurTxn;
use crate::suivi::{
    ETENDUE_COMMIT, ETENDUE_DEVERROUILLAGE, ETENDUE_ENVOI, ETENDUE_VALIDATION, ETENDUE_VERROU,
    IdTransaction,
};

/// Ce qu'on veut obtenir sur l'équipement.
///
/// ```no_run
/// use nos_data::arbre::ArbreDonnees;
/// use nos_data::fusion::Edition;
/// use nos_txn::plan::CibleModification;
///
/// # fn exemple(b: ArbreDonnees, e: Edition) {
/// let _par_arbre = CibleModification::Voulue(b);
/// let _par_edition = CibleModification::Edition(e);
/// # }
/// ```
#[derive(Debug, Clone)]
pub enum CibleModification {
    /// La config voulue B, complète (portée `Config`).
    Voulue(ArbreDonnees),
    /// Une édition à appliquer sur la copie gardée : B = copie A puis
    /// `appliquer_edition(.., OperationParDefaut::Fusion)`. Une édition inapplicable donne
    /// [`ErreurTxn::Donnees`] et aucun plan.
    Edition(Edition),
}

/// Une étape du plan, dans l'ordre d'exécution. Une seule étape `Editer` par plan en J1.
///
/// `Display` : l'opération NETCONF puis le datastore (`lock candidate`, `edit-config candidate`,
/// `validate candidate`, `commit`, `unlock candidate`) ; c'est le texte de la ligne `étapes` de
/// [`Plan::afficher`].
///
/// ```
/// use nos_data::arbre::IdDatastore;
/// use nos_txn::plan::EtapePlan;
///
/// let e = EtapePlan::Editer(IdDatastore::Candidate);
/// assert_eq!(e.to_string(), "edit-config candidate");
/// assert_eq!(e.operation_netconf(), "edit-config");
/// assert_eq!(e.etendue(), "envoi");
/// assert_eq!(EtapePlan::ValiderCandidat.to_string(), "commit");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtapePlan {
    /// `lock` du datastore.
    Verrouiller(IdDatastore),
    /// `edit-config` du datastore avec [`Plan::charge`] ; `default-operation` vient de
    /// [`Plan::operation_defaut`] ; `test-option` et `error-option` sont absents en J1.
    Editer(IdDatastore),
    /// `validate` du datastore (source).
    Valider(IdDatastore),
    /// `commit` de `candidate` vers `running`.
    ValiderCandidat,
    /// `unlock` du datastore.
    Deverrouiller(IdDatastore),
}

impl EtapePlan {
    /// Nom de l'opération NETCONF : `lock`, `edit-config`, `validate`, `commit`, `unlock`. Sert à
    /// comparer les étapes du plan aux messages réellement envoyés (invariant P2).
    ///
    /// ```
    /// use nos_txn::plan::EtapePlan;
    ///
    /// assert_eq!(EtapePlan::ValiderCandidat.operation_netconf(), "commit");
    /// ```
    pub fn operation_netconf(&self) -> &'static str {
        match self {
            EtapePlan::Verrouiller(_) => "lock",
            EtapePlan::Editer(_) => "edit-config",
            EtapePlan::Valider(_) => "validate",
            EtapePlan::ValiderCandidat => "commit",
            EtapePlan::Deverrouiller(_) => "unlock",
        }
    }

    /// Nom de l'étendue de suivi de l'étape (`verrou`, `envoi`, `validation`, `commit`,
    /// `deverrouillage`).
    ///
    /// ```
    /// use nos_data::arbre::IdDatastore;
    /// use nos_txn::plan::EtapePlan;
    ///
    /// assert_eq!(EtapePlan::Verrouiller(IdDatastore::Running).etendue(), "verrou");
    /// ```
    pub fn etendue(&self) -> &'static str {
        match self {
            EtapePlan::Verrouiller(_) => ETENDUE_VERROU,
            EtapePlan::Editer(_) => ETENDUE_ENVOI,
            EtapePlan::Valider(_) => ETENDUE_VALIDATION,
            EtapePlan::ValiderCandidat => ETENDUE_COMMIT,
            EtapePlan::Deverrouiller(_) => ETENDUE_DEVERROUILLAGE,
        }
    }
}

impl fmt::Display for EtapePlan {
    /// `<opération> <datastore>`, ou `commit` seul.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EtapePlan::Verrouiller(d)
            | EtapePlan::Editer(d)
            | EtapePlan::Valider(d)
            | EtapePlan::Deverrouiller(d) => write!(f, "{} {}", self.operation_netconf(), d.nom()),
            EtapePlan::ValiderCandidat => f.write_str("commit"),
        }
    }
}

/// Empreinte d'un plan : 32 octets (SHA-256, voir la documentation du module).
///
/// `Display` : 64 chiffres hexadécimaux minuscules. `FromStr` : exactement 64 chiffres
/// hexadécimaux (minuscules ou majuscules), aller-retour avec `Display`.
///
/// ```
/// use nos_txn::plan::EmpreintePlan;
///
/// let e = EmpreintePlan::depuis_octets([0xab; 32]);
/// assert_eq!(e.to_string(), "ab".repeat(32));
/// assert_eq!(e.octets()[0], 0xab);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EmpreintePlan([u8; 32]);

impl EmpreintePlan {
    /// Construit une empreinte à partir de ses octets (tests, relecture).
    ///
    /// ```
    /// use nos_txn::plan::EmpreintePlan;
    ///
    /// assert_eq!(EmpreintePlan::depuis_octets([0; 32]).octets(), &[0u8; 32]);
    /// ```
    pub fn depuis_octets(octets: [u8; 32]) -> EmpreintePlan {
        EmpreintePlan(octets)
    }

    /// Les 32 octets.
    ///
    /// ```
    /// use nos_txn::plan::EmpreintePlan;
    ///
    /// assert_eq!(EmpreintePlan::depuis_octets([1; 32]).octets().len(), 32);
    /// ```
    pub fn octets(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for EmpreintePlan {
    /// 64 chiffres hexadécimaux minuscules.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in &self.0 {
            write!(f, "{o:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for EmpreintePlan {
    type Err = ErreurTxn;

    /// # Erreurs
    ///
    /// [`ErreurTxn::EmpreinteInvalide`] : longueur différente de 64 ou caractère non hexadécimal.
    fn from_str(_texte: &str) -> Result<EmpreintePlan, ErreurTxn> {
        unimplemented!("WP123")
    }
}

/// Le plan d'une transaction sur **un** équipement : tout ce qui sera envoyé, rien d'autre.
///
/// Le plan ne contient que des données (pas de fermeture, pas de connexion) : il peut être affiché,
/// comparé et présenté plus tard à [`appliquer_plan`](crate::application::appliquer_plan). Les octets
/// de `charge` ne sont jamais régénérés.
///
/// ```no_run
/// # fn exemple(plan: nos_txn::plan::Plan) {
/// if plan.est_vide() {
///     println!("{}", plan.resume());
/// } else {
///     println!("{}", plan.afficher());
/// }
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Plan {
    /// Identifiant de la transaction (nouveau à chaque calcul, voir `IdTransaction::nouveau`).
    pub id: IdTransaction,
    /// Équipement visé.
    pub equipement: IdEquipement,
    /// Version de la copie gardée A sur laquelle le plan est calculé.
    pub version_base: NumeroCommit,
    /// Datastore écrit (`reglages.cible`).
    pub cible: IdDatastore,
    /// Différence `norm(A)` → `norm(B)` (sert au résumé et à l'édition ; **pas** au commit du
    /// magasin, voir `appliquer_plan` étape 9).
    pub difference: Difference,
    /// Config voulue B telle que donnée ou construite (non normalisée, validée).
    pub voulue: ArbreDonnees,
    /// Édition dont `charge` est l'encodage.
    pub edition_envoyee: Edition,
    /// Octets exacts du contenu de `<config>` (compact, sans enveloppe). Vide si le plan est vide.
    pub charge: Vec<u8>,
    /// Étapes dans l'ordre d'exécution. Vide si le plan est vide.
    pub etapes: Vec<EtapePlan>,
    /// Empreinte du plan.
    pub empreinte: EmpreintePlan,
    /// `default-operation` écrit dans l'`edit-config` : `reglages.operation_par_defaut` au calcul
    /// (ajout du contrat WP106 : le plan est autonome, ce que l'on envoie ne dépend pas des
    /// réglages présents plus tard). Fait partie de l'empreinte.
    pub operation_defaut: OperationParDefaut,
}

impl Plan {
    /// `true` si rien ne sera envoyé (`etapes` vide).
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// assert_eq!(plan.est_vide(), plan.etapes.is_empty());
    /// # }
    /// ```
    pub fn est_vide(&self) -> bool {
        self.etapes.is_empty()
    }

    /// Le « natif » : exactement [`Plan::charge`], sans aucun reformatage (`NSO-TXN-DRYRUN-03`).
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// assert_eq!(plan.natif(), plan.charge.as_slice());
    /// # }
    /// ```
    pub fn natif(&self) -> &[u8] {
        &self.charge
    }

    /// Résumé lisible, une ligne par changement, mêmes règles et même texte que
    /// `nos_devices::ecarts::RapportEcarts::texte` (WP105 §4.2) appliquées à `difference` (la
    /// différence va ici de la copie vers la config voulue : `+` = sera créé sur l'équipement,
    /// `-` = sera supprimé) :
    ///
    /// - valeur modifiée : `- <chemin> = <ancienne>` puis `+ <chemin> = <nouvelle>` ;
    /// - créé : une ligne `+ <chemin> = <valeur>` par feuille et par entrée de liste de feuilles du
    ///   sous-arbre, dans l'ordre de l'arbre ; un nœud sans feuille (conteneur à `presence`) :
    ///   `+ <chemin>` ;
    /// - supprimé : même règle avec `-` ;
    /// - déplacé : `> <chemin> : <avant> -> <apres>` (`premier`, `dernier`, `avant <entrée>`,
    ///   `apres <entrée>`).
    ///
    /// Les changements sont triés par `CheminDonnees::cmp` (ordre stable). Chaque ligne se termine par
    /// `\n`. Plan vide : `aucun changement\n`. Aucune couleur, aucun en-tête. Déterministe.
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// // - /ex-conf:conf/interface[nom='eth0']/description = ancienne
    /// // + /ex-conf:conf/interface[nom='eth0']/description = nouvelle
    /// print!("{}", plan.resume());
    /// # }
    /// ```
    pub fn resume(&self) -> String {
        unimplemented!("WP123")
    }

    /// Texte complet du plan (style `commit dry-run outformat native`, `NSO-TXN-DRYRUN-02`,
    /// `NSO-TXN-DRYRUN-04`), déterministe (ni identifiant de transaction ni date) :
    ///
    /// ```text
    /// équipement : r1
    /// version de base : 12
    /// empreinte : <64 chiffres hexadécimaux>
    /// étapes : lock candidate, edit-config candidate, validate candidate, commit, unlock candidate
    ///
    /// changements :
    /// <résumé, voir resume()>
    ///
    /// natif :
    /// <charge>
    /// ```
    ///
    /// Détails : une ligne vide sépare l'en-tête, `changements :` et `natif :` ; les étapes sont
    /// séparées par `, ` (`étapes : aucune` pour un plan vide) ; le natif est la charge décodée en
    /// UTF-8 (elle est valide par construction) suivie d'**un** `\n` ; pour un plan vide la section
    /// `natif :` est omise. Le texte natif est donc égal, octet pour octet, à [`Plan::charge`].
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// let texte = plan.afficher();
    /// assert!(texte.starts_with("équipement : "));
    /// # }
    /// ```
    pub fn afficher(&self) -> String {
        unimplemented!("WP123")
    }
}

/// Calcule le plan qui transforme la copie `base` (A, avec sa version) en `voulue` (B), **sans
/// aucune entrée-sortie ni connexion** (pure, sauf le compteur de `IdTransaction::nouveau`).
///
/// Les sept étapes du calcul, la normalisation, le plan vide, les étapes selon les réglages et
/// l'empreinte sont décrits dans la documentation du module. `base.arbre` et `voulue` doivent avoir
/// la même empreinte de schéma.
///
/// # Déterminisme (invariant P5)
///
/// Mêmes `(equipement, base, voulue, reglages)` : mêmes `charge`, `etapes`, `empreinte`,
/// `difference` et `edition_envoyee`. Seul `id` change d'un appel à l'autre. L'ordre dans lequel B a
/// été construit n'a aucune influence (l'ordre des enfants d'un arbre est canonique, I5 de `nos-data`).
///
/// # Erreurs
///
/// [`ErreurTxn::ValidationRefusee`] (avec tous les chemins fautifs) ; [`ErreurTxn::Donnees`]
/// (`SchemaDifferent`, encodage) ; [`ErreurTxn::Equipement`] (cible de réglages inconnue).
///
/// ```no_run
/// use nos_connect::profil::ReglagesEffectifs;
/// use nos_data::arbre::ArbreDonnees;
/// use nos_store::moteur::{ConfigStockee, IdEquipement};
/// use nos_txn::plan::calculer_plan;
///
/// # fn exemple(a: &ConfigStockee, b: &ArbreDonnees, reglages: &ReglagesEffectifs)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let plan = calculer_plan(&IdEquipement::nouveau("r1")?, a, b, reglages)?;
/// println!("{}", plan.afficher());
/// # Ok(()) }
/// ```
pub fn calculer_plan(
    _equipement: &IdEquipement,
    _base: &ConfigStockee,
    _voulue: &ArbreDonnees,
    _reglages: &ReglagesEffectifs,
) -> Result<Plan, ErreurTxn> {
    unimplemented!("WP123")
}

/// Prépare un plan pour l'équipement `equipement` : ne se connecte pas.
///
/// 1. `inventaire.obtenir(equipement)` : absent → [`ErreurTxn::EquipementInconnu`] ; fiche illisible →
///    [`ErreurTxn::Equipement`] ;
/// 2. `magasin.lire_config(equipement, schema)` : `None` → [`ErreurTxn::EquipementNonSynchronise`] ;
///    autre erreur (dont `SchemaIncompatible`) → [`ErreurTxn::Stockage`] ;
/// 3. B : `Voulue(b)` → `b` ; `Edition(e)` → copie de A puis
///    `appliquer_edition(.., OperationParDefaut::Fusion)` (erreur → [`ErreurTxn::Donnees`]) ;
/// 4. [`calculer_plan`] avec la version de la copie comme `version_base`.
///
/// Les `reglages` viennent de l'appelant, qui les calcule sans connexion par
/// `Equipement::reglages_hors_ligne(&profil)` (WP105 ; `CapacitesInconnues` tant qu'aucun `<hello>`
/// n'a été mémorisé : l'appelant range cette erreur dans [`ErreurTxn::Equipement`]) ou, avec une
/// session ouverte, par `session.reglages()`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::profil::ReglagesEffectifs;
/// use nos_data::arbre::ArbreDonnees;
/// use nos_devices::inventaire::Inventaire;
/// use nos_store::moteur::{IdEquipement, Magasin};
/// use nos_txn::plan::{preparer_plan, CibleModification};
/// use nos_yang::contexte::ContexteYang;
///
/// # fn exemple(b: ArbreDonnees, magasin: &Magasin, schema: &Arc<ContexteYang>, reglages: &ReglagesEffectifs)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let inventaire = Inventaire::sur(magasin);
/// let plan = preparer_plan(
///     &IdEquipement::nouveau("r1")?,
///     CibleModification::Voulue(b),
///     &inventaire,
///     magasin,
///     schema,
///     reglages,
/// )?;
/// println!("{}", plan.resume());
/// # Ok(()) }
/// ```
pub fn preparer_plan(
    _equipement: &IdEquipement,
    _cible: CibleModification,
    _inventaire: &Inventaire<'_>,
    _magasin: &Magasin,
    _schema: &Arc<ContexteYang>,
    _reglages: &ReglagesEffectifs,
) -> Result<Plan, ErreurTxn> {
    unimplemented!("WP123")
}
