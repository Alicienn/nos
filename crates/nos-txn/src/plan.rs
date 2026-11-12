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
//! `ControlerSynchro` est le `get-config` de `running` (racines du profil) fait **avant** l'envoi,
//! juste après le `lock` quand il y en a un ; `appliquer_plan` le compare à la copie A comme
//! `comparer` (WP105) et refuse en cas d'écart (`HorsSynchro`, `NSO-TXN-HORSBANDE-01`). « Hors
//! synchro » ne vaut **que dans le périmètre des racines du profil** (`filtres_lecture`) : une
//! modification faite hors de ces racines n'est pas vue.
//!
//! | `reglages.cible` | `verrouiller` | `valider` | Étapes, dans l'ordre |
//! |---|---|---|---|
//! | `Candidate` | oui | oui | `Verrouiller(C)`, `ControlerSynchro`, `Editer(C)`, `Valider(C)`, `ValiderCandidat`, `Deverrouiller(C)` |
//! | `Candidate` | oui | non | `Verrouiller(C)`, `ControlerSynchro`, `Editer(C)`, `ValiderCandidat`, `Deverrouiller(C)` |
//! | `Candidate` | non | (tout) | **refusée en J1** (voir ci-dessous) |
//! | `Running` | oui | (ignoré) | `Verrouiller(R)`, `ControlerSynchro`, `Editer(R)`, `Deverrouiller(R)` |
//! | `Running` | non | (ignoré) | `ControlerSynchro`, `Editer(R)` |
//!
//! `valider` vaut « le profil le veut **et** `:validate` est annoncée » (calculé par
//! `ReglagesEffectifs`). Aucune étape `Valider` en cible `Running` en J1. Une seule étape `Editer` par
//! plan. Cible `Candidate` **sans verrou** : refusée (sans le verrou, une session coupée laisse
//! `candidate` modifié, car seule la libération d'un verrou abandonne les changements, RFC 6241
//! §8.3.5.2) : [`ErreurTxn::Equipement`] (`ProfilIncompatible`). Une cible autre que `Running` ou
//! `Candidate` est refusée de la même façon. Un profil incompatible avec les capacités est refusé plus
//! tôt, par `reglages_effectifs` (WP104).
//!
//! La **relecture** finale n'est pas une étape du plan : `appliquer_plan` la fait juste après le point
//! d'effet (`ValiderCandidat`, ou `Editer` sur `running`), **avant** tout `Deverrouiller`.
//!
//! # Empreinte ([`EmpreintePlan`])
//!
//! SHA-256 (FIPS 180-4, crate `sha2` du workspace) de la suite d'octets :
//! `"nos-txn-plan-v2"` (15 octets ASCII), puis `lp(équipement)`, `version_base` (`u64`
//! petit-boutiste), `lp(cible.nom())`, `lp(operation_defaut.nom_xml())`, `lp(empreinte du schéma, 32
//! octets)`, `lp(mode_defauts.parametre())`, nombre d'étapes (`u32` petit-boutiste), pour chaque étape un
//! octet de genre (1 `Verrouiller`, 2 `Editer`, 3 `Valider`, 4 `ValiderCandidat`, 5 `Deverrouiller`,
//! 6 `ControlerSynchro`) suivi de `lp(datastore.nom())` sauf pour les genres 4 et 6, puis `lp(charge)`,
//! où `lp(x)` est la longueur de `x` en `u32` petit-boutiste suivie de ses octets. L'identifiant de
//! transaction n'en fait pas partie. Mêmes entrées, même empreinte, sur toutes les machines et d'un
//! processus à l'autre (aucun hachage aléatoire de `std`).

use std::fmt;
use std::str::FromStr;

use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::arbre::{Position, VueNoeud};
use nos_data::codec_xml::{OptionsEncodage, encoder_edition_xml};
use nos_data::defauts::{ModeDefauts, forme_explicite, forme_reduite};
use nos_data::diff::{Difference, GenreChangement, diff};
use nos_data::fusion::{Edition, OperationParDefaut, appliquer_edition};
use nos_data::validation::{OptionsValidation, Portee, valider};
use nos_devices::inventaire::Inventaire;
use nos_store::moteur::{ConfigStockee, IdEquipement, Magasin, NumeroCommit};
use nos_yang::contexte::{ContexteYang, EmpreinteSchema};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use nos_connect::profil::ReglagesEffectifs;

use crate::erreurs::ErreurTxn;
use crate::suivi::{
    ETENDUE_COMMIT, ETENDUE_CONTROLE_SYNCHRO, ETENDUE_DEVERROUILLAGE, ETENDUE_ENVOI,
    ETENDUE_VALIDATION, ETENDUE_VERROU, IdTransaction,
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
#[derive(Clone)]
pub enum CibleModification {
    /// La config voulue B, complète (portée `Config`).
    Voulue(ArbreDonnees),
    /// Une édition à appliquer sur la copie gardée : B = copie A puis
    /// `appliquer_edition(.., OperationParDefaut::Fusion)`. Une édition inapplicable donne
    /// [`ErreurTxn::Donnees`] et aucun plan.
    Edition(Edition),
}

impl fmt::Debug for CibleModification {
    /// Une **taille** seulement (nombre de nœuds de B, nombre de racines de l'édition) : jamais les
    /// valeurs de configuration.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CibleModification::Voulue(b) => f
                .debug_struct("Voulue")
                .field("noeuds", &b.taille())
                .finish(),
            CibleModification::Edition(e) => f
                .debug_struct("Edition")
                .field("racines", &e.racines.len())
                .finish(),
        }
    }
}

/// Une étape du plan, dans l'ordre d'exécution. Une seule étape `Editer` par plan en J1.
///
/// `Display` : l'opération NETCONF puis le datastore (`lock candidate`, `get-config running`,
/// `edit-config candidate`, `validate candidate`, `commit`, `unlock candidate`) ; c'est le texte de la
/// ligne `étapes` de [`Plan::afficher`].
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
    /// `get-config` de `running` (racines du profil) comparé à la copie A : écart → `HorsSynchro`.
    ControlerSynchro,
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
    /// Nom de l'opération NETCONF : `lock`, `get-config`, `edit-config`, `validate`, `commit`, `unlock`. Sert à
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
            EtapePlan::ControlerSynchro => "get-config",
            EtapePlan::Editer(_) => "edit-config",
            EtapePlan::Valider(_) => "validate",
            EtapePlan::ValiderCandidat => "commit",
            EtapePlan::Deverrouiller(_) => "unlock",
        }
    }

    /// Nom de l'étendue de suivi de l'étape (`verrou`, `controle_synchro`, `envoi`, `validation`,
    /// `commit`, `deverrouillage`).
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
            EtapePlan::ControlerSynchro => ETENDUE_CONTROLE_SYNCHRO,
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
            EtapePlan::ControlerSynchro => f.write_str("get-config running"),
        }
    }
}

/// Indice du **point d'effet** dans `etapes` : la première étape `ValiderCandidat`, sinon la première
/// `Editer(Running)` ; `None` s'il n'y en a pas (plan vide). C'est l'envoi de cette étape qui peut
/// changer `running` : avant, un échec laisse `running` intact.
///
/// ```
/// use nos_data::arbre::IdDatastore::{Candidate, Running};
/// use nos_txn::plan::{indice_point_effet, EtapePlan::*};
///
/// assert_eq!(indice_point_effet(&[Verrouiller(Candidate), ControlerSynchro, Editer(Candidate), ValiderCandidat]), Some(3));
/// assert_eq!(indice_point_effet(&[ControlerSynchro, Editer(Running)]), Some(1));
/// assert_eq!(indice_point_effet(&[]), None);
/// ```
pub fn indice_point_effet(etapes: &[EtapePlan]) -> Option<usize> {
    etapes
        .iter()
        .position(|e| matches!(e, EtapePlan::ValiderCandidat))
        .or_else(|| {
            etapes
                .iter()
                .position(|e| matches!(e, EtapePlan::Editer(IdDatastore::Running)))
        })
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
    fn from_str(texte: &str) -> Result<EmpreintePlan, ErreurTxn> {
        let invalide = |raison: &str| ErreurTxn::EmpreinteInvalide {
            texte: texte.to_owned(),
            raison: raison.to_owned(),
        };
        if texte.len() != 64 {
            return Err(invalide("64 chiffres hexadécimaux sont attendus"));
        }
        let mut octets = [0u8; 32];
        for (i, paire) in texte.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let haut = (paire[0] as char)
                .to_digit(16)
                .ok_or_else(|| invalide("caractère non hexadécimal"))?;
            let bas = (paire[1] as char)
                .to_digit(16)
                .ok_or_else(|| invalide("caractère non hexadécimal"))?;
            octets[i] = ((haut << 4) | bas) as u8;
        }
        Ok(EmpreintePlan(octets))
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
#[derive(Clone)]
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
    /// Empreinte du schéma de la copie et de la config voulue (ajout du contrat WP106). Fait partie
    /// de l'empreinte ; `appliquer_plan` refuse un schéma d'options différent.
    pub empreinte_schema: EmpreinteSchema,
    /// Mode `with-defaults` utilisé pour normaliser au calcul (ajout du contrat WP106) ; la
    /// vérification (`ControlerSynchro`, relecture) utilise **celui-ci**, pas celui des options. Fait
    /// partie de l'empreinte.
    pub mode_defauts: ModeDefauts,
}

impl fmt::Debug for Plan {
    /// Identifiants, version, étapes, empreinte et **tailles** seulement (nombre de changements,
    /// nombre d'octets de la charge) : jamais le contenu de la configuration.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("id", &self.id)
            .field("equipement", &self.equipement)
            .field("version_base", &self.version_base)
            .field("cible", &self.cible)
            .field("changements", &self.difference.changements().len())
            .field("octets_charge", &self.charge.len())
            .field("etapes", &self.etapes)
            .field("empreinte", &self.empreinte)
            .finish_non_exhaustive()
    }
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
        if self.difference.est_vide() {
            return "aucun changement\n".to_owned();
        }
        let mut changements: Vec<_> = self.difference.changements().iter().collect();
        changements.sort_by(|a, b| a.chemin.cmp(&b.chemin));
        let mut texte = String::new();
        for changement in changements {
            match &changement.genre {
                GenreChangement::ValeurModifiee { avant, apres } => {
                    texte.push_str(&format!(
                        "- {} = {}\n+ {} = {}\n",
                        changement.chemin,
                        avant.canonique(),
                        changement.chemin,
                        apres.canonique()
                    ));
                }
                GenreChangement::Cree { contenu, .. } => {
                    ecrire_resume_sous_arbre(&mut texte, contenu.vue(), "+");
                }
                GenreChangement::Supprime { ancien, .. } => {
                    ecrire_resume_sous_arbre(&mut texte, ancien.vue(), "-");
                }
                GenreChangement::Deplace { avant, apres } => {
                    texte.push_str(&format!(
                        "> {} : {} -> {}\n",
                        changement.chemin,
                        texte_position(avant),
                        texte_position(apres)
                    ));
                }
            }
        }
        texte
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
        let etapes = if self.etapes.is_empty() {
            "aucune".to_owned()
        } else {
            self.etapes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut texte = format!(
            "équipement : {}\nversion de base : {}\nempreinte : {}\nétapes : {}\n\nchangements :\n{}",
            self.equipement,
            self.version_base,
            self.empreinte,
            etapes,
            self.resume()
        );
        if !self.charge.is_empty() {
            texte.push('\n');
            texte.push_str("natif :\n");
            // Le codec produit toujours du UTF-8 valide.
            texte.push_str(&String::from_utf8_lossy(&self.charge));
            texte.push('\n');
        }
        texte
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
/// (`SchemaDifferent`, encodage) ; [`ErreurTxn::Equipement`] (`ProfilIncompatible` : cible `Candidate`
/// sans verrou, ou cible autre que `Candidate` et `Running`).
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
    equipement: &IdEquipement,
    base: &ConfigStockee,
    voulue: &ArbreDonnees,
    reglages: &ReglagesEffectifs,
) -> Result<Plan, ErreurTxn> {
    valider(
        voulue,
        &OptionsValidation {
            portee: Portee::Config,
        },
    )
    .map_err(ErreurTxn::ValidationRefusee)?;
    if base.empreinte_schema != voulue.empreinte_schema() {
        return Err(ErreurTxn::Donnees(
            nos_data::erreurs::ErreurDonnees::SchemaDifferent {
                attendu: base.empreinte_schema,
                trouve: voulue.empreinte_schema(),
            },
        ));
    }
    if base.empreinte_schema != base.arbre.empreinte_schema() {
        return Err(ErreurTxn::Donnees(
            nos_data::erreurs::ErreurDonnees::SchemaDifferent {
                attendu: base.empreinte_schema,
                trouve: base.arbre.empreinte_schema(),
            },
        ));
    }
    if reglages.cible != IdDatastore::Candidate && reglages.cible != IdDatastore::Running {
        return Err(profil_incompatible(
            equipement,
            format!("cible {} interdite en J1", reglages.cible.nom()),
        ));
    }
    if reglages.cible == IdDatastore::Candidate && !reglages.verrouiller {
        return Err(profil_incompatible(
            equipement,
            "candidate exige un verrou en J1".to_owned(),
        ));
    }
    let mode = reglages.mode_defauts;
    let (a, b) = if mode == ModeDefauts::Explicite {
        (forme_explicite(&base.arbre), forme_explicite(voulue))
    } else {
        (forme_reduite(&base.arbre), forme_reduite(voulue))
    };
    let difference = diff(&a, &b).map_err(ErreurTxn::Donnees)?;
    let edition_envoyee = difference.en_edition(reglages.suppression);
    let charge = encoder_edition_xml(&edition_envoyee, &OptionsEncodage::default())
        .map_err(ErreurTxn::Donnees)?
        .into_bytes();
    let etapes = if difference.est_vide() {
        Vec::new()
    } else {
        let d = reglages.cible;
        let mut v = Vec::with_capacity(6);
        if reglages.verrouiller {
            v.push(EtapePlan::Verrouiller(d));
        }
        v.push(EtapePlan::ControlerSynchro);
        v.push(EtapePlan::Editer(d));
        if d == IdDatastore::Candidate {
            if reglages.valider {
                v.push(EtapePlan::Valider(d));
            }
            v.push(EtapePlan::ValiderCandidat);
        }
        if reglages.verrouiller {
            v.push(EtapePlan::Deverrouiller(d));
        }
        v
    };
    let empreinte = empreinte_plan(equipement, base, reglages, &etapes, &charge);
    Ok(Plan {
        id: IdTransaction::nouveau(),
        equipement: equipement.clone(),
        version_base: base.version,
        cible: reglages.cible,
        difference,
        voulue: voulue.clone(),
        edition_envoyee,
        charge,
        etapes,
        empreinte,
        operation_defaut: reglages.operation_par_defaut,
        empreinte_schema: base.empreinte_schema,
        mode_defauts: mode,
    })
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
/// Les erreurs de `nos-devices` et du magasin sont rangées **explicitement** dans `Equipement` et
/// `Stockage` (aucun `From`).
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
    equipement: &IdEquipement,
    cible: CibleModification,
    inventaire: &Inventaire<'_>,
    magasin: &Magasin,
    schema: &Arc<ContexteYang>,
    reglages: &ReglagesEffectifs,
) -> Result<Plan, ErreurTxn> {
    if inventaire
        .obtenir(equipement)
        .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?
        .is_none()
    {
        return Err(ErreurTxn::EquipementInconnu {
            equipement: equipement.clone(),
        });
    }
    let base = magasin
        .lire_config(equipement, schema)
        .map_err(ErreurTxn::Stockage)?
        .ok_or_else(|| ErreurTxn::EquipementNonSynchronise {
            equipement: equipement.clone(),
        })?;
    let voulue = match cible {
        CibleModification::Voulue(arbre) => arbre,
        CibleModification::Edition(edition) => {
            let mut arbre = base.arbre.clone();
            appliquer_edition(&mut arbre, &edition, OperationParDefaut::Fusion)
                .map_err(ErreurTxn::Donnees)?;
            arbre
        }
    };
    calculer_plan(equipement, &base, &voulue, reglages)
}

fn profil_incompatible(equipement: &IdEquipement, raison: String) -> ErreurTxn {
    ErreurTxn::Equipement(Box::new(
        nos_devices::erreurs::ErreurEquipement::ProfilIncompatible {
            equipement: equipement.clone(),
            raison,
        },
    ))
}

fn ajouter_longueur(h: &mut Sha256, octets: &[u8]) {
    h.update((octets.len() as u32).to_le_bytes());
    h.update(octets);
}

fn empreinte_plan(
    equipement: &IdEquipement,
    base: &ConfigStockee,
    reglages: &ReglagesEffectifs,
    etapes: &[EtapePlan],
    charge: &[u8],
) -> EmpreintePlan {
    let mut h = Sha256::new();
    h.update(b"nos-txn-plan-v2");
    ajouter_longueur(&mut h, equipement.as_str().as_bytes());
    h.update(base.version.0.to_le_bytes());
    ajouter_longueur(&mut h, reglages.cible.nom().as_bytes());
    ajouter_longueur(&mut h, reglages.operation_par_defaut.nom_xml().as_bytes());
    ajouter_longueur(&mut h, &base.empreinte_schema.octets());
    ajouter_longueur(&mut h, reglages.mode_defauts.parametre().as_bytes());
    h.update((etapes.len() as u32).to_le_bytes());
    for etape in etapes {
        match etape {
            EtapePlan::Verrouiller(d) => {
                h.update([1]);
                ajouter_longueur(&mut h, d.nom().as_bytes());
            }
            EtapePlan::Editer(d) => {
                h.update([2]);
                ajouter_longueur(&mut h, d.nom().as_bytes());
            }
            EtapePlan::Valider(d) => {
                h.update([3]);
                ajouter_longueur(&mut h, d.nom().as_bytes());
            }
            EtapePlan::ValiderCandidat => h.update([4]),
            EtapePlan::Deverrouiller(d) => {
                h.update([5]);
                ajouter_longueur(&mut h, d.nom().as_bytes());
            }
            EtapePlan::ControlerSynchro => h.update([6]),
        }
    }
    ajouter_longueur(&mut h, charge);
    EmpreintePlan::depuis_octets(h.finalize().into())
}

fn ecrire_resume_sous_arbre(out: &mut String, noeud: VueNoeud<'_>, signe: &str) {
    if let Some(valeur) = noeud.valeur() {
        out.push_str(&format!(
            "{signe} {} = {}\n",
            noeud.chemin(),
            valeur.canonique()
        ));
    }
    let enfants = noeud.enfants();
    if enfants.is_empty() && noeud.valeur().is_none() {
        out.push_str(&format!("{signe} {}\n", noeud.chemin()));
    }
    for enfant in enfants {
        ecrire_resume_sous_arbre(out, enfant, signe);
    }
}

fn texte_position(position: &Position) -> String {
    match position {
        Position::Premier => "premier".to_owned(),
        Position::Dernier => "dernier".to_owned(),
        Position::Avant(predicat) => format!("avant {}", chemin_predicat(predicat)),
        Position::Apres(predicat) => format!("apres {}", chemin_predicat(predicat)),
    }
}

fn chemin_predicat(predicat: &nos_data::chemin::Predicat) -> String {
    use nos_data::chemin::Etape;
    let chemin = nos_data::chemin::CheminDonnees::racine().joindre(Etape {
        module: None,
        nom: "x".to_owned(),
        predicat: predicat.clone(),
    });
    chemin.to_string().trim_start_matches("/x").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    // exigence: BRIEF-SIG-1
    #[test]
    fn empreinte_accepte_les_majuscules_et_refuse_les_formats_invalides() {
        let texte = "AB".repeat(32);
        let empreinte: EmpreintePlan = texte.parse().expect("empreinte hexadécimale valide");
        assert_eq!(empreinte.to_string(), "ab".repeat(32));
        assert!(matches!(
            "abc".parse::<EmpreintePlan>(),
            Err(ErreurTxn::EmpreinteInvalide { .. })
        ));
        assert!(matches!(
            "zz".repeat(32).parse::<EmpreintePlan>(),
            Err(ErreurTxn::EmpreinteInvalide { .. })
        ));
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[test]
    fn resume_position_affiche_les_predicats_de_liste() {
        use nos_data::chemin::Predicat;

        let avant = Position::Avant(Predicat::Cles(vec![("id".to_owned(), "a'b".to_owned())]));
        assert_eq!(texte_position(&avant), "avant [id=\"a'b\"]");
        assert_eq!(texte_position(&Position::Premier), "premier");
        assert_eq!(texte_position(&Position::Dernier), "dernier");
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn insertion_de_liste_encode_une_cle_avec_apostrophe() {
        let yang = r#"module quote-key { yang-version 1.1; namespace "urn:test:quote-key"; prefix qk;
            list entree {
                key "k1 k2"; ordered-by user;
                leaf k1 { type string; }
                leaf k2 { type string; }
                leaf valeur { type string; }
            }
        }"#;
        let schema = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .expect("module YANG valide")
            .compiler()
            .expect("schéma YANG valide");
        let schema = Arc::new(schema);
        let schema = Arc::clone(&schema);
        let mut base = ArbreDonnees::nouveau(Arc::clone(&schema));
        for (k1, k2, valeur) in [("a'b", "second", "stable")] {
            for (feuille, contenu) in [("k1", k1), ("k2", k2), ("valeur", valeur)] {
                let chemin = nos_data::chemin::CheminDonnees::analyser(&format!(
                    "/quote-key:entree[k1=\"{k1}\"][k2='{k2}']/{feuille}"
                ))
                .expect("chemin de base valide");
                base.definir_texte(&chemin, contenu)
                    .expect("valeur de base valide");
            }
        }
        let mut cible = ArbreDonnees::nouveau(Arc::clone(&schema));
        for (k1, k2, valeur) in [("nouvelle", "cle", "nouveau"), ("a'b", "second", "stable")] {
            for (feuille, contenu) in [("k1", k1), ("k2", k2), ("valeur", valeur)] {
                let chemin = nos_data::chemin::CheminDonnees::analyser(&format!(
                    "/quote-key:entree[k1=\"{k1}\"][k2='{k2}']/{feuille}"
                ))
                .expect("chemin de cible valide");
                cible
                    .definir_texte(&chemin, contenu)
                    .expect("valeur de cible valide");
            }
        }
        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: nos_data::fusion::Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Reduire,
            filtres_lecture: Vec::new(),
        };
        let stockee = ConfigStockee {
            empreinte_schema: schema.empreinte(),
            arbre: base,
            version: NumeroCommit(1),
        };
        let id = IdEquipement::nouveau("quote").expect("identifiant valide");
        let plan = calculer_plan(&id, &stockee, &cible, &reglages)
            .expect("le plan encode les clés contenant une apostrophe");
        let xml = std::str::from_utf8(&plan.charge).expect("XML UTF-8 valide");
        assert!(
            xml.contains("yang:key=\"[k1=&quot;a'b&quot;][k2='second']\""),
            "{xml}"
        );
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn representations_publiques_du_plan_couvrent_leurs_variantes() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module affichage { yang-version 1.1; namespace \"urn:test:affichage\"; prefix a; leaf nom { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG valide")
                .compiler()
                .expect("schéma YANG valide"),
        );
        let voulue = ArbreDonnees::nouveau(Arc::clone(&schema));
        let edition = Edition::nouvelle(Arc::clone(&schema));
        let debug_voulue = format!("{:?}", CibleModification::Voulue(voulue));
        let debug_edition = format!("{:?}", CibleModification::Edition(edition));
        assert!(debug_voulue.contains("Voulue"));
        assert!(debug_edition.contains("Edition"));

        let etapes = [
            (
                EtapePlan::Verrouiller(IdDatastore::Candidate),
                "lock",
                ETENDUE_VERROU,
            ),
            (
                EtapePlan::ControlerSynchro,
                "get-config",
                ETENDUE_CONTROLE_SYNCHRO,
            ),
            (
                EtapePlan::Editer(IdDatastore::Running),
                "edit-config",
                ETENDUE_ENVOI,
            ),
            (
                EtapePlan::Valider(IdDatastore::Candidate),
                "validate",
                ETENDUE_VALIDATION,
            ),
            (EtapePlan::ValiderCandidat, "commit", ETENDUE_COMMIT),
            (
                EtapePlan::Deverrouiller(IdDatastore::Running),
                "unlock",
                ETENDUE_DEVERROUILLAGE,
            ),
        ];
        for (etape, operation, etendue) in etapes {
            assert_eq!(etape.operation_netconf(), operation);
            assert_eq!(etape.etendue(), etendue);
            assert!(!etape.to_string().is_empty());
        }
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn indice_point_effet_choisit_commit_ou_edit_running() {
        assert_eq!(
            indice_point_effet(&[
                EtapePlan::Editer(IdDatastore::Running),
                EtapePlan::ValiderCandidat,
            ]),
            Some(1)
        );
        assert_eq!(
            indice_point_effet(&[EtapePlan::Editer(IdDatastore::Candidate)]),
            None
        );
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[test]
    fn positions_apres_et_sous_arbre_vide_sont_lisibles() {
        use nos_data::chemin::Predicat;

        assert_eq!(
            texte_position(&Position::Apres(Predicat::Cles(vec![(
                "id".to_owned(),
                "7".to_owned(),
            )]))),
            "apres [id='7']"
        );
        let schema = ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                "module presence { yang-version 1.1; namespace \"urn:test:presence\"; prefix p; container marque { presence \"active\"; } }",
                FormatSource::Yang,
            )
            .expect("module YANG valide")
            .compiler()
            .expect("schéma YANG valide");
        let mut arbre = ArbreDonnees::nouveau(Arc::new(schema));
        let chemin = nos_data::chemin::CheminDonnees::analyser("/presence:marque")
            .expect("chemin de conteneur valide");
        arbre.creer(&chemin).expect("conteneur presence créé");
        let mut resume = String::new();
        ecrire_resume_sous_arbre(&mut resume, arbre.racines()[0], "+");
        assert_eq!(resume, "+ /presence:marque\n");
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn empreinte_expose_ses_octets_et_plan_resume_une_suppression() {
        let empreinte = EmpreintePlan::depuis_octets([0x5a; 32]);
        assert_eq!(empreinte.octets(), &[0x5a; 32]);

        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module resume-suppression { yang-version 1.1; namespace \"urn:test:resume-suppression\"; prefix rs; leaf nom { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG valide")
                .compiler()
                .expect("schéma YANG valide"),
        );
        let chemin = nos_data::chemin::CheminDonnees::analyser("/resume-suppression:nom")
            .expect("chemin de feuille valide");
        let mut base = ArbreDonnees::nouveau(Arc::clone(&schema));
        base.definir_texte(&chemin, "ancien")
            .expect("valeur de base valide");
        let voulue = ArbreDonnees::nouveau(Arc::clone(&schema));
        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: nos_data::fusion::Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Reduire,
            filtres_lecture: Vec::new(),
        };
        let stockee = ConfigStockee {
            empreinte_schema: schema.empreinte(),
            arbre: base,
            version: NumeroCommit(2),
        };
        let plan = calculer_plan(
            &IdEquipement::nouveau("resume").expect("identifiant valide"),
            &stockee,
            &voulue,
            &reglages,
        )
        .expect("calcul du plan valide");
        assert_eq!(plan.resume(), "- /resume-suppression:nom = ancien\n");
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn calcul_refuse_les_deux_formes_de_schema_incoherent() {
        let schema_a = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module schema-a { yang-version 1.1; namespace \"urn:test:schema-a\"; prefix a; leaf valeur { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG A valide")
                .compiler()
                .expect("schéma A valide"),
        );
        let schema_b = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module schema-b { yang-version 1.1; namespace \"urn:test:schema-b\"; prefix b; leaf valeur { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG B valide")
                .compiler()
                .expect("schéma B valide"),
        );
        let base_a = ArbreDonnees::nouveau(Arc::clone(&schema_a));
        let voulue_a = ArbreDonnees::nouveau(Arc::clone(&schema_a));
        let voulue_b = ArbreDonnees::nouveau(Arc::clone(&schema_b));
        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: nos_data::fusion::Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Reduire,
            filtres_lecture: Vec::new(),
        };
        let id = IdEquipement::nouveau("schema").expect("identifiant valide");
        let base_stockee = ConfigStockee {
            empreinte_schema: schema_a.empreinte(),
            arbre: base_a.clone(),
            version: NumeroCommit(1),
        };
        assert!(matches!(
            calculer_plan(&id, &base_stockee, &voulue_b, &reglages),
            Err(ErreurTxn::Donnees(
                nos_data::erreurs::ErreurDonnees::SchemaDifferent { .. }
            ))
        ));

        let arbre_b = ArbreDonnees::nouveau(Arc::clone(&schema_b));
        let empreinte_incoherente = ConfigStockee {
            empreinte_schema: schema_a.empreinte(),
            arbre: arbre_b,
            version: NumeroCommit(1),
        };
        assert!(matches!(
            calculer_plan(&id, &empreinte_incoherente, &voulue_a, &reglages),
            Err(ErreurTxn::Donnees(
                nos_data::erreurs::ErreurDonnees::SchemaDifferent { .. }
            ))
        ));
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[test]
    fn resume_signale_le_deplacement_d_une_entree_ordonne_utilisateur() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module resume-ordre { yang-version 1.1; namespace \"urn:test:resume-ordre\"; prefix ro; list regle { key id; ordered-by user; leaf id { type uint32; } leaf action { type string; } } }",
                    FormatSource::Yang,
                )
                .expect("module YANG valide")
                .compiler()
                .expect("schéma YANG valide"),
        );
        let mut base = ArbreDonnees::nouveau(Arc::clone(&schema));
        let mut voulue = ArbreDonnees::nouveau(Arc::clone(&schema));
        for id in [1, 2, 3] {
            for arbre in [&mut base, &mut voulue] {
                for (feuille, valeur) in [("id", id.to_string()), ("action", "ok".to_owned())] {
                    let chemin = nos_data::chemin::CheminDonnees::analyser(&format!(
                        "/resume-ordre:regle[id='{id}']/{feuille}"
                    ))
                    .expect("chemin de donnée valide");
                    arbre
                        .definir_texte(&chemin, &valeur)
                        .expect("valeur valide");
                }
            }
        }
        let entree = nos_data::chemin::CheminDonnees::analyser("/resume-ordre:regle[id='3']")
            .expect("chemin de liste valide");
        voulue
            .placer(&entree, Position::Premier)
            .expect("déplacement en tête valide");
        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: nos_data::fusion::Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Reduire,
            filtres_lecture: Vec::new(),
        };
        let stockee = ConfigStockee {
            empreinte_schema: schema.empreinte(),
            arbre: base,
            version: NumeroCommit(3),
        };
        let plan = calculer_plan(
            &IdEquipement::nouveau("ordre").expect("identifiant valide"),
            &stockee,
            &voulue,
            &reglages,
        )
        .expect("calcul du plan valide");
        assert!(plan.resume().contains("> /resume-ordre:regle[id='3'] :"));
    }
}
