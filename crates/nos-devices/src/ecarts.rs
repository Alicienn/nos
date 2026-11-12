//! Détection des écarts entre la copie gardée et l'équipement (contrat WP105, J1).
//!
//! Équivalent de `check-sync` (en phase ou non, `NSO-DEVICE-CHECKSYNC-03`) et de `compare-config`
//! (le détail de chaque différence, `NSO-DEVICE-COMPARE-01`, `NSO-DEVICE-COMPARE-02`) : les deux
//! utilisent la **même fonction** ([`verifier_ecarts`]) ; l'appelant (la CLI) choisit l'affichage.
//! J1 relit toute la config de l'équipement ; la lecture incrémentale (empreintes, compteurs de
//! changement) est réservée à J2 et J8.
//!
//! ## États
//!
//! | [`EtatSynchro`] | Sens | Équivalent NSO |
//! |---|---|---|
//! | `EnPhase` | la différence est vide | `in-sync` |
//! | `Ecart` | la différence n'est pas vide | `out-of-sync` |
//! | `JamaisSynchronise` | aucune copie gardée : l'équipement est déclaré mais aucun `sync-from` n'a réussi (`NSO-DEVICE-CHECKSYNC-04`) | `unknown` |
//!
//! `error` de NSO est une [`ErreurEquipement`] (équipement injoignable, réponse illisible…) : on ne
//! rend **jamais** `EnPhase` quand l'équipement n'a pas répondu. `locked` et `unsupported` n'existent
//! pas en J1. `JamaisSynchronise` est un **état** (`Ok`), pas une erreur ; la différence est alors vide
//! (pas un « écart complet ») et l'équipement n'est pas contacté.
//!
//! ## Valeurs par défaut (`NSO-DEVICE-DEFAUTS-02` à `NSO-DEVICE-DEFAUTS-04`)
//!
//! Avant de comparer, [`comparer`] ramène les deux côtés à la même forme selon le mode effectif
//! (`ReglagesEffectifs::mode_defauts`, qui vient du profil ou du `with-defaults` de l'équipement) :
//!
//! | Mode | Normalisation | Raison |
//! |---|---|---|
//! | `Reduire` (`trim`) | `forme_reduite` des deux côtés | une feuille égale à son défaut compte comme absente (`RFC6243-2.2-MUST-1`, `RFC6243-2.2.1-MUST-1`, `RFC6243-3.2-MUST-1`) |
//! | `RapporterTout` (`report-all`) | `forme_reduite` des deux côtés | le défaut affiché par l'équipement est accepté (`RFC6243-2.1.1-MUST-1`, `RFC6243-3.1-MUST-1`) |
//! | `RapporterToutMarque` (`report-all-tagged`) | `forme_reduite` des deux côtés | idem |
//! | `Explicite` (`explicit`) | `forme_explicite` des deux côtés | la présence compte (`RFC6243-2.3-MUST-1`, `RFC6243-2.3.1-MUST-1`) |
//!
//! `forme_reduite` ou `forme_explicite` est **toujours** appelée avant `diff` (rappel du contrat
//! `nos-data` : `diff` compte les nœuds marqués comme des nœuds ordinaires). Les listes
//! `ordered-by system` sont triées par `nos-data` (leur ordre ne compte pas, `RFC7950-7.7.7.1-SHOULD-1`) ;
//! l'ordre d'une liste `ordered-by user` compte et donne un changement `Deplace`
//! (`RFC7950-7.8.5-MUST-1`).
//!
//! ## Sens et ordre
//!
//! La différence va de la **copie gardée vers l'équipement** : `Cree` = présent sur l'équipement
//! seulement (ligne `+`), `Supprime` = présent dans la copie seulement (ligne `-`), `ValeurModifiee`
//! (`-` ancienne valeur de la copie puis `+` valeur de l'équipement), `Deplace` (ordre différent).
//! Le sens est celui de `compare-config` : une ligne `+` existe sur l'équipement et manque dans
//! l'outil (`NSO-DEVICE-COMPARE-02`). Un seul changement par chemin (granularité de `nos-data`).
//!
//! ## Performance (`BRIEF-PERF-1`)
//!
//! `comparer` est la fonction mesurée par `benches/ecarts.rs` (WP122). Pour `n` nœuds côté copie et
//! `m` côté équipement : deux normalisations en `O(n + m)` (une copie de chaque arbre) puis `diff` en
//! `O(n log n)` (liste `ordered-by user` : voir `nos-data`). Mémoire de pointe : les deux arbres
//! normalisés en plus des deux d'origine. **Raccourci permis** (WP122, sortie identique) : dans
//! les modes autres qu'`Explicite`, si `gardee == lue` (égalité sémantique de `nos-data`, `O(n)` sans
//! allocation ; elle ignore les marques et la normalisation ne dépend pas d'elles), la différence est
//! vide sans normaliser. Il est **interdit** en mode `Explicite`, où une marque change le résultat.
//!
//! ```no_run
//! use nos_devices::ecarts::{verifier_ecarts, EtatSynchro};
//!
//! # async fn exemple<C: nos_connect::netconf_client::Connecteur>(
//! #     connecteur: &C, eq: nos_devices::inventaire::Equipement,
//! #     schema: std::sync::Arc<nos_yang::contexte::ContexteYang>, magasin: nos_store::moteur::Magasin,
//! # ) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
//! let rapport = verifier_ecarts(connecteur, &eq, None, &schema, &magasin).await?;
//! if rapport.etat == EtatSynchro::Ecart {
//!     print!("{}", rapport.texte());
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;

use nos_connect::netconf_client::{Connecteur, SessionEquipement};
use nos_connect::profil::ReglagesEffectifs;
use nos_data::arbre::{ArbreDonnees, Position, SousArbre, VueNoeud};
use nos_data::chemin::{CheminDonnees, Predicat};
use nos_data::defauts::{ModeDefauts, forme_explicite, forme_reduite};
use nos_data::diff::{Changement, Difference, GenreChangement, diff};
use nos_data::erreurs::ErreurDonnees;
use nos_data::valeur::Valeur;
use nos_store::moteur::{ConfigStockee, IdEquipement, Magasin, NumeroCommit};
use nos_yang::contexte::ContexteYang;
use nos_yang::schema::GenreNoeud;

use crate::erreurs::ErreurEquipement;
use crate::inventaire::{Equipement, Inventaire};
use crate::synchro::lire_config_equipement;

/// État de synchronisation d'un équipement (voir le tableau du module).
///
/// ```
/// use nos_devices::ecarts::EtatSynchro;
///
/// assert_eq!(EtatSynchro::EnPhase.etiquette_nso(), "in-sync");
/// assert_eq!(EtatSynchro::Ecart.etiquette_nso(), "out-of-sync");
/// assert_eq!(EtatSynchro::JamaisSynchronise.etiquette_nso(), "unknown");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtatSynchro {
    /// La copie gardée et l'équipement sont égaux après normalisation.
    EnPhase,
    /// Au moins une différence.
    Ecart,
    /// Aucune copie gardée.
    JamaisSynchronise,
}

impl EtatSynchro {
    /// Valeur de `check-sync` de NSO (`NSO-DEVICE-CHECKSYNC-03`) : `in-sync`, `out-of-sync`,
    /// `unknown`.
    ///
    /// ```
    /// assert_eq!(nos_devices::ecarts::EtatSynchro::Ecart.etiquette_nso(), "out-of-sync");
    /// ```
    pub fn etiquette_nso(&self) -> &'static str {
        match self {
            EtatSynchro::EnPhase => "in-sync",
            EtatSynchro::Ecart => "out-of-sync",
            EtatSynchro::JamaisSynchronise => "unknown",
        }
    }
}

/// Résultat de [`verifier_ecarts`].
///
/// Invariants : `etat == EnPhase` si et seulement si `difference.est_vide()` et une copie existe ;
/// `JamaisSynchronise` implique `difference` vide et `version_reference == None`.
///
/// ```no_run
/// # fn exemple(rapport: nos_devices::ecarts::RapportEcarts) {
/// for c in rapport.changements_tries() {
///     println!("{}", c.chemin);
/// }
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct RapportEcarts {
    /// En phase, écart ou jamais synchronisé.
    pub etat: EtatSynchro,
    /// De la copie gardée vers l'équipement, après normalisation des défauts (ordre de `diff`).
    pub difference: Difference,
    /// Version de la copie gardée qui a servi de référence (`ConfigStockee::version`), lue avant la
    /// lecture de l'équipement ; `None` si jamais synchronisé.
    pub version_reference: Option<NumeroCommit>,
}

impl RapportEcarts {
    /// `true` si `etat == EnPhase`.
    ///
    /// ```no_run
    /// # fn exemple(rapport: nos_devices::ecarts::RapportEcarts) {
    /// assert!(rapport.en_phase() == rapport.difference.est_vide());
    /// # }
    /// ```
    pub fn en_phase(&self) -> bool {
        self.etat == EtatSynchro::EnPhase
    }

    /// Les changements triés par chemin (`CheminDonnees::cmp`, ordre stable : deux exécutions sur les
    /// mêmes entrées donnent la même liste). Chaque chemin n'apparaît qu'une fois.
    ///
    /// ```no_run
    /// # fn exemple(rapport: &nos_devices::ecarts::RapportEcarts) {
    /// let tries = rapport.changements_tries();
    /// assert!(tries.windows(2).all(|w| w[0].chemin < w[1].chemin));
    /// # }
    /// ```
    pub fn changements_tries(&self) -> Vec<&Changement> {
        let mut liste: Vec<&Changement> = self.difference.changements().iter().collect();
        liste.sort_by(|a, b| a.chemin.cmp(&b.chemin));
        liste
    }

    /// Texte à la façon de `compare-config` : **vide** quand il n'y a aucune différence
    /// (`NSO-DEVICE-COMPARE-01`). Sinon, pour chaque changement dans l'ordre de
    /// [`changements_tries`](RapportEcarts::changements_tries), des lignes terminées par `\n` :
    ///
    /// - `ValeurModifiee` : `- <chemin> = <ancienne>` puis `+ <chemin> = <nouvelle>` (valeurs en
    ///   forme canonique, `Valeur::canonique`) ;
    /// - `Cree` : une ligne `+ <chemin> = <valeur>` par feuille et par entrée de liste de feuilles
    ///   du sous-arbre créé, dans l'ordre de l'arbre ; un nœud sans feuille (conteneur à
    ///   `presence`) : `+ <chemin>` ;
    /// - `Supprime` : même règle avec `-` ;
    /// - `Deplace` : `> <chemin> : <avant> -> <apres>` où la position s'écrit `premier`, `dernier`,
    ///   `avant <entrée>` ou `apres <entrée>` (`<entrée>` : le prédicat comme dans un chemin, par
    ///   exemple `[id='3']`).
    ///
    /// `+` : présent sur l'équipement seulement ; `-` : présent dans la copie gardée seulement
    /// (`NSO-DEVICE-COMPARE-02`). Un chemin s'écrit comme `CheminDonnees::to_string`. Aucun en-tête,
    /// aucune couleur.
    ///
    /// ```no_run
    /// # fn exemple(rapport: &nos_devices::ecarts::RapportEcarts) {
    /// // Exemple de sortie pour une description modifiée :
    /// // - /ex-conf:conf/description = ancienne
    /// // + /ex-conf:conf/description = nouvelle
    /// print!("{}", rapport.texte());
    /// # }
    /// ```
    pub fn texte(&self) -> String {
        if self.difference.est_vide() {
            return String::new();
        }
        let mut res = String::new();
        for c in self.changements_tries() {
            match &c.genre {
                GenreChangement::ValeurModifiee { avant, apres } => {
                    let ch = c.chemin.to_string();
                    let v_avant = avant.canonique();
                    let v_apres = apres.canonique();
                    res.push_str("- ");
                    res.push_str(&ch);
                    res.push_str(" = ");
                    res.push_str(&v_avant);
                    res.push('\n');
                    res.push_str("+ ");
                    res.push_str(&ch);
                    res.push_str(" = ");
                    res.push_str(&v_apres);
                    res.push('\n');
                }
                GenreChangement::Cree { contenu, .. } => {
                    ecrire_sous_arbre(&mut res, "+", &c.chemin, contenu);
                }
                GenreChangement::Supprime { ancien, .. } => {
                    ecrire_sous_arbre(&mut res, "-", &c.chemin, ancien);
                }
                GenreChangement::Deplace { avant, apres } => {
                    let ch = c.chemin.to_string();
                    let pos_avant = formater_position(avant);
                    let pos_apres = formater_position(apres);
                    res.push_str("> ");
                    res.push_str(&ch);
                    res.push_str(" : ");
                    res.push_str(&pos_avant);
                    res.push_str(" -> ");
                    res.push_str(&pos_apres);
                    res.push('\n');
                }
            }
        }
        res
    }
}

/// Écrit la valeur d'un prédicat selon la syntaxe XPath RFC/YANG.
fn formater_litteral(sortie: &mut String, val: &str) {
    if val.contains('\'') {
        sortie.push('"');
        for c in val.chars() {
            if c == '\\' || c == '"' {
                sortie.push('\\');
            }
            sortie.push(c);
        }
        sortie.push('"');
    } else {
        sortie.push('\'');
        sortie.push_str(val);
        sortie.push('\'');
    }
}

/// Produit le prédicat au format texte comme dans un chemin (`[k='v']` ou `[.='v']`).
fn formater_predicat(pred: &Predicat) -> String {
    let mut s = String::new();
    match pred {
        Predicat::Aucun => {}
        Predicat::Valeur(v) => {
            s.push_str("[.=");
            formater_litteral(&mut s, v);
            s.push(']');
        }
        Predicat::Cles(cles) => {
            for (nom, val) in cles {
                s.push('[');
                s.push_str(nom);
                s.push('=');
                formater_litteral(&mut s, val);
                s.push(']');
            }
        }
    }
    s
}

/// Formate une position de liste ordonnée par l'utilisateur pour l'affichage de diff.
fn formater_position(pos: &Position) -> String {
    match pos {
        Position::Premier => "premier".to_owned(),
        Position::Dernier => "dernier".to_owned(),
        Position::Avant(pred) => format!("avant {}", formater_predicat(pred)),
        Position::Apres(pred) => format!("apres {}", formater_predicat(pred)),
    }
}

/// Parcourt récursivement un sous-arbre dans l'ordre de l'arbre pour en extraire toutes les feuilles.
fn collecter_feuilles_sous_arbre<'a>(
    vue: VueNoeud<'a>,
    feuilles: &mut Vec<(CheminDonnees, &'a Valeur)>,
) {
    match vue.schema().genre() {
        GenreNoeud::Feuille | GenreNoeud::ListeFeuilles => {
            if let Some(val) = vue.valeur() {
                feuilles.push((vue.chemin(), val));
            }
        }
        _ => {
            for enfant in vue.enfants() {
                collecter_feuilles_sous_arbre(enfant, feuilles);
            }
        }
    }
}

/// Émet les lignes texte correspondant à un sous-arbre créé ou supprimé.
fn ecrire_sous_arbre(
    sortie: &mut String,
    signe: &str,
    chemin_racine: &CheminDonnees,
    sous_arbre: &SousArbre,
) {
    let mut feuilles = Vec::new();
    collecter_feuilles_sous_arbre(sous_arbre.vue(), &mut feuilles);
    if feuilles.is_empty() {
        sortie.push_str(signe);
        sortie.push(' ');
        sortie.push_str(&chemin_racine.to_string());
        sortie.push('\n');
    } else {
        for (chemin, valeur) in feuilles {
            let val = valeur.canonique();
            sortie.push_str(signe);
            sortie.push(' ');
            sortie.push_str(&chemin.to_string());
            sortie.push_str(" = ");
            sortie.push_str(&val);
            sortie.push('\n');
        }
    }
}

/// Compare la copie gardée et la config lue de l'équipement : **fonction pure** (aucune
/// entrée-sortie, aucun état). Normalise selon `mode` (tableau du module) puis calcule
/// `diff(gardee, lue)` : de la copie vers l'équipement. Complexité et raccourci permis : voir
/// « Performance » dans la documentation du module.
///
/// # Erreurs
///
/// `ErreurDonnees::SchemaDifferent { attendu: empreinte de gardee, trouve: empreinte de lue }`
/// si les deux arbres n'ont pas la même empreinte de schéma (vérifiée avant tout travail). La fonction
/// ne connaît pas l'équipement : elle rend l'erreur de `nos-data` telle quelle ; `verifier_ecarts` la
/// range dans [`ErreurEquipement::Donnees`].
///
/// ```no_run
/// # use nos_data::{arbre::ArbreDonnees, defauts::ModeDefauts};
/// # fn exemple(gardee: &ArbreDonnees, lue: &ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let d = nos_devices::ecarts::comparer(gardee, lue, ModeDefauts::Reduire)?;
/// println!("{}", d.est_vide());
/// # Ok(()) }
/// ```
pub fn comparer(
    gardee: &ArbreDonnees,
    lue: &ArbreDonnees,
    mode: ModeDefauts,
) -> Result<Difference, ErreurDonnees> {
    if gardee.empreinte_schema() != lue.empreinte_schema() {
        return Err(ErreurDonnees::SchemaDifferent {
            attendu: gardee.empreinte_schema(),
            trouve: lue.empreinte_schema(),
        });
    }

    if mode != ModeDefauts::Explicite && gardee == lue {
        return Ok(Difference::vide(Arc::clone(gardee.schema())));
    }

    let (norm_gardee, norm_lue) = match mode {
        ModeDefauts::Explicite => (forme_explicite(gardee), forme_explicite(lue)),
        ModeDefauts::Reduire | ModeDefauts::RapporterTout | ModeDefauts::RapporterToutMarque => {
            (forme_reduite(gardee), forme_reduite(lue))
        }
    };

    diff(&norm_gardee, &norm_lue)
}

/// Vérifie l'écart sur une session déjà ouverte. **Ne modifie rien** : ni la copie, ni l'historique
/// (le magasin n'est lu que par un instantané). Séquence :
///
/// 1. fiche absente → [`ErreurEquipement::EquipementInconnu`] (aucune connexion utilisée) ;
/// 2. copie absente → `Ok(RapportEcarts { etat: JamaisSynchronise, difference: vide, version_reference: None })`,
///    sans lire l'équipement ;
/// 3. réglages : ceux de la session (`session.reglages()`) priment ; `reglages` sert si la session
///    n'en a pas (`warn` sans contenu s'ils diffèrent) ; aucun des deux : [`ErreurEquipement::ProfilIncompatible`] ;
/// 4. [`lire_config_equipement`](crate::synchro::lire_config_equipement) (racines du profil seulement :
///    un changement hors de ces racines n'est pas un écart) ;
/// 5. [`comparer`] avec `reglages.mode_defauts` ; `EnPhase` si la différence est vide, sinon `Ecart`.
///
/// La copie est lue (étapes 1 et 2, un seul instantané) **avant** la lecture de l'équipement ; la
/// version lue est `version_reference`. Une synchronisation concurrente entre les deux n'est pas
/// détectée en J1.
///
/// # Erreurs
///
/// Celles de `lire_config_equipement` ; [`ErreurEquipement::Stockage`] (dont `SchemaIncompatible`) ;
/// [`ErreurEquipement::Donnees`] (`SchemaDifferent`). Jamais `EnPhase` en cas d'erreur.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::SessionEquipement;
/// # use nos_devices::inventaire::Equipement;
/// # use nos_store::moteur::Magasin;
/// # use nos_yang::contexte::ContexteYang;
/// # async fn exemple<S: SessionEquipement>(session: &mut S, eq: Equipement, schema: Arc<ContexteYang>, magasin: Magasin)
/// #     -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let rapport = nos_devices::ecarts::verifier_ecarts_sur_session(session, &eq, None, &schema, &magasin).await?;
/// println!("{}", rapport.etat.etiquette_nso());
/// # Ok(()) }
/// ```
/// Charge la copie de référence de l'équipement dans un unique instantané de lecture du magasin.
///
/// Renvoie `Ok(None)` si l'équipement est dans l'inventaire mais n'a jamais été synchronisé.
/// Renvoie `Err(ErreurEquipement::EquipementInconnu)` si la fiche est absente.
fn charger_copie_reference(
    magasin: &Magasin,
    id: &IdEquipement,
    schema: &Arc<ContexteYang>,
) -> Result<Option<ConfigStockee>, ErreurEquipement> {
    let vue = magasin.lecture().map_err(|e| ErreurEquipement::Stockage {
        equipement: id.clone(),
        source: e,
    })?;
    let fiche = vue.lire_fiche(id).map_err(|e| ErreurEquipement::Stockage {
        equipement: id.clone(),
        source: e,
    })?;
    if fiche.is_none() {
        return Err(ErreurEquipement::EquipementInconnu { id: id.clone() });
    }
    vue.lire_config(id, schema)
        .map_err(|e| ErreurEquipement::Stockage {
            equipement: id.clone(),
            source: e,
        })
}

/// Exécute la détection d'écarts à partir d'une copie gardée déjà lue dans l'instantané initial.
async fn verifier_ecarts_avec_copie<S: SessionEquipement>(
    session: &mut S,
    eq: &Equipement,
    reglages: Option<&ReglagesEffectifs>,
    schema: &Arc<ContexteYang>,
    copie: ConfigStockee,
) -> Result<RapportEcarts, ErreurEquipement> {
    // 3. Détermination des réglages effectifs
    let session_reglages = session.reglages().cloned();
    let effectifs = match (&session_reglages, reglages) {
        (Some(s), Some(arg)) => {
            if s != arg {
                tracing::warn!(
                    equipement = %eq.id,
                    "les réglages effectifs de la session diffèrent de l'argument"
                );
            }
            s.clone()
        }
        (Some(s), None) => s.clone(),
        (None, Some(arg)) => (*arg).clone(),
        (None, None) => {
            return Err(ErreurEquipement::ProfilIncompatible {
                equipement: eq.id.clone(),
                raison: "aucun réglage disponible pour cet équipement".to_owned(),
            });
        }
    };

    // 4. Lecture de la config de l'équipement
    let arbre_lue = lire_config_equipement(&eq.id, session, &effectifs, schema).await?;

    // 5. Comparaison des configurations
    let difference = comparer(&copie.arbre, &arbre_lue, effectifs.mode_defauts).map_err(|e| {
        ErreurEquipement::Donnees {
            equipement: eq.id.clone(),
            source: e,
        }
    })?;

    let etat = if difference.est_vide() {
        EtatSynchro::EnPhase
    } else {
        EtatSynchro::Ecart
    };

    Ok(RapportEcarts {
        etat,
        difference,
        version_reference: Some(copie.version),
    })
}

/// Vérifie l'écart sur une session déjà ouverte. **Ne modifie rien** : ni la copie, ni l'historique
/// (le magasin n'est lu que par un instantané). Séquence :
///
/// 1. fiche absente → [`ErreurEquipement::EquipementInconnu`] (aucune connexion utilisée) ;
/// 2. copie absente → `Ok(RapportEcarts { etat: JamaisSynchronise, difference: vide, version_reference: None })`,
///    sans lire l'équipement ;
/// 3. réglages : ceux de la session (`session.reglages()`) priment ; `reglages` sert si la session
///    n'en a pas (`warn` sans contenu s'ils diffèrent) ; aucun des deux : [`ErreurEquipement::ProfilIncompatible`] ;
/// 4. [`lire_config_equipement`](crate::synchro::lire_config_equipement) (racines du profil seulement :
///    un changement hors de ces racines n'est pas un écart) ;
/// 5. [`comparer`] avec `reglages.mode_defauts` ; `EnPhase` si la différence est vide, sinon `Ecart`.
///
/// La copie est lue (étapes 1 et 2, un seul instantané) **avant** la lecture de l'équipement ; la
/// version lue est `version_reference`. Une synchronisation concurrente entre les deux n'est pas
/// détectée en J1.
///
/// # Erreurs
///
/// Celles de `lire_config_equipement` ; [`ErreurEquipement::Stockage`] (dont `SchemaIncompatible`) ;
/// [`ErreurEquipement::Donnees`] (`SchemaDifferent`). Jamais `EnPhase` en cas d'erreur.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::SessionEquipement;
/// # use nos_devices::inventaire::Equipement;
/// # use nos_store::moteur::Magasin;
/// # use nos_yang::contexte::ContexteYang;
/// # async fn exemple<S: SessionEquipement>(session: &mut S, eq: Equipement, schema: Arc<ContexteYang>, magasin: Magasin)
/// #     -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let rapport = nos_devices::ecarts::verifier_ecarts_sur_session(session, &eq, None, &schema, &magasin).await?;
/// println!("{}", rapport.etat.etiquette_nso());
/// # Ok(()) }
/// ```
pub async fn verifier_ecarts_sur_session<S: SessionEquipement>(
    session: &mut S,
    eq: &Equipement,
    reglages: Option<&ReglagesEffectifs>,
    schema: &Arc<ContexteYang>,
    magasin: &Magasin,
) -> Result<RapportEcarts, ErreurEquipement> {
    let copie = match charger_copie_reference(magasin, &eq.id, schema)? {
        Some(c) => c,
        None => {
            return Ok(RapportEcarts {
                etat: EtatSynchro::JamaisSynchronise,
                difference: Difference::vide(Arc::clone(schema)),
                version_reference: None,
            });
        }
    };

    verifier_ecarts_avec_copie(session, eq, reglages, schema, copie).await
}

/// Vérifie l'écart d'un équipement (`check-sync` et `compare-config`, `NSO-DEVICE-CHECKSYNC-06` :
/// l'équipement est désigné par son nom). Mêmes étapes que
/// [`verifier_ecarts_sur_session`], avec ouverture de la connexion **après** les étapes 1 et 2
/// (pas de connexion pour `EquipementInconnu` ni `JamaisSynchronise`) puis fermeture de la session
/// (une erreur de fermeture est journalisée en `warn`, jamais rendue).
///
/// # Erreurs
///
/// Celles de `verifier_ecarts_sur_session`, plus [`ErreurEquipement::IdentifiantsAbsents`] et
/// [`ErreurEquipement::Connexion`] (équipement injoignable : erreur typée qui nomme l'équipement).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::Connecteur;
/// # use nos_devices::inventaire::Equipement;
/// # use nos_store::moteur::Magasin;
/// # use nos_yang::contexte::ContexteYang;
/// # async fn exemple<C: Connecteur>(connecteur: &C, eq: Equipement, schema: Arc<ContexteYang>, magasin: Magasin)
/// #     -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let rapport = nos_devices::ecarts::verifier_ecarts(connecteur, &eq, None, &schema, &magasin).await?;
/// println!("{}", rapport.en_phase());
/// # Ok(()) }
/// ```
pub async fn verifier_ecarts<C: Connecteur>(
    connecteur: &C,
    eq: &Equipement,
    reglages: Option<&ReglagesEffectifs>,
    schema: &Arc<ContexteYang>,
    magasin: &Magasin,
) -> Result<RapportEcarts, ErreurEquipement> {
    // 1 et 2. Fiche et copie lues dans un seul instantané avant la connexion
    let copie = match charger_copie_reference(magasin, &eq.id, schema)? {
        Some(c) => c,
        None => {
            return Ok(RapportEcarts {
                etat: EtatSynchro::JamaisSynchronise,
                difference: Difference::vide(Arc::clone(schema)),
                version_reference: None,
            });
        }
    };

    let cible = Inventaire::cible_ssh(eq)?;
    let mut session = connecteur
        .ouvrir(&cible, None)
        .await
        .map_err(|e| ErreurEquipement::depuis_connexion(eq.id.clone(), e))?;

    let resultat = verifier_ecarts_avec_copie(&mut session, eq, reglages, schema, copie).await;

    if let Err(e) = session.fermer().await {
        tracing::warn!(
            equipement = %eq.id,
            erreur = %e,
            "échec de la fermeture de la session après vérification d'écarts"
        );
    }

    resultat
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_connect::erreurs::ErreurConnexion;
    use nos_connect::netconf_client::{
        Capacites, Connecteur, Filtre, OptionsEdition, SessionEquipement,
    };
    use nos_connect::netconf_transport::CibleSsh;
    use nos_connect::profil::ReglagesEffectifs;
    use nos_data::arbre::{ArbreDonnees, IdDatastore, Position};
    use nos_data::chemin::{CheminDonnees, Predicat};
    use nos_data::defauts::ModeDefauts;
    use nos_data::diff::diff;
    use nos_data::fusion::{OperationParDefaut, Suppression};
    use nos_data::valeur::Valeur;
    use nos_store::moteur::{Horodatage, Magasin, NumeroCommit};
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

    use super::*;
    use crate::erreurs::ErreurEquipement;
    use crate::inventaire::{Equipement, Inventaire, SourceIdentifiants};

    const YANG_TEST: &str = r#"module test-ecarts {
  yang-version 1.1;
  namespace "urn:test:ecarts";
  prefix te;

  container params {
    leaf mtu { type uint16; default 1500; }
    leaf nom { type string; }
  }

  container conteneur-presence {
    presence "activé";
    leaf niveau { type uint8; }
  }

  list interface {
    key "nom";
    leaf nom { type string; }
    leaf debit { type uint32; default 1000; }
  }

  list regle {
    key "seq";
    ordered-by user;
    leaf seq { type uint32; }
    leaf action { type string; }
  }

  choice type-ip {
    default ipv4;
    case ipv4 {
      leaf adresse-v4 { type string; default "0.0.0.0"; }
    }
    case ipv6 {
      leaf adresse-v6 { type string; }
    }
  }
}
"#;

    fn contexte() -> Arc<ContexteYang> {
        let constructeur = ConstructeurContexte::nouveau()
            .ajouter_module_texte(YANG_TEST, FormatSource::Yang)
            .expect("syntaxe YANG valide");
        Arc::new(constructeur.compiler().expect("compilation"))
    }

    struct SessionMock {
        reponse_config: Vec<u8>,
        reglages: Option<ReglagesEffectifs>,
        capacites: Capacites,
        fermeture_ok: bool,
    }

    impl SessionMock {
        fn nouveau(reponse_config: Vec<u8>) -> Self {
            Self {
                reponse_config,
                reglages: None,
                capacites: Capacites::default(),
                fermeture_ok: true,
            }
        }
    }

    impl SessionEquipement for SessionMock {
        fn capacites(&self) -> &Capacites {
            &self.capacites
        }

        fn est_utilisable(&self) -> bool {
            true
        }

        fn reglages(&self) -> Option<&ReglagesEffectifs> {
            self.reglages.as_ref()
        }

        async fn lire_config(
            &mut self,
            _source: IdDatastore,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            Ok(self.reponse_config.clone())
        }

        async fn lire_etat(
            &mut self,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn obtenir_schema(
            &mut self,
            _module: &str,
            _revision: Option<&str>,
            _format: &str,
        ) -> Result<String, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn editer(
            &mut self,
            _cible: IdDatastore,
            _contenu: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn verrouiller(&mut self, _datastore: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn deverrouiller(&mut self, _datastore: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn valider(&mut self, _datastore: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn fermer(self) -> Result<(), ErreurConnexion> {
            if self.fermeture_ok {
                Ok(())
            } else {
                Err(ErreurConnexion::SessionFermee)
            }
        }
    }

    struct ConnecteurMock {
        session: std::sync::Mutex<Option<SessionMock>>,
        erreur_ouverture: bool,
    }

    impl Connecteur for ConnecteurMock {
        type Session = SessionMock;

        async fn ouvrir(
            &self,
            _cible: &CibleSsh,
            _annulations: Option<Arc<dyn nos_connect::netconf_client::ObservateurEchanges>>,
        ) -> Result<Self::Session, ErreurConnexion> {
            if self.erreur_ouverture {
                return Err(ErreurConnexion::Reseau {
                    hote: "127.0.0.1:830".to_owned(),
                    message: "refus".to_owned(),
                });
            }
            self.session
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| ErreurConnexion::Reseau {
                    hote: "127.0.0.1:830".to_owned(),
                    message: "session absente".to_owned(),
                })
        }
    }

    fn reglages_test() -> ReglagesEffectifs {
        ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Reduire,
            filtres_lecture: vec!["<params xmlns=\"urn:test:ecarts\"/>".to_owned()],
        }
    }

    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.3-MUST-1
    #[test]
    fn normalisation_defaut_conteneur_sans_presence() {
        let ctx = contexte();
        let mut a = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let ch_nom = CheminDonnees::analyser("/test-ecarts:params/nom").expect("chemin");
        a.definir_feuille(&ch_nom, Valeur::Chaine("routeur".to_owned()))
            .expect("définition");
        let ch_mtu = CheminDonnees::analyser("/test-ecarts:params/mtu").expect("chemin");
        a.definir_feuille(&ch_mtu, Valeur::Uint16(1500))
            .expect("définition");

        let mut b = ArbreDonnees::nouveau(Arc::clone(&ctx));
        b.definir_feuille(&ch_nom, Valeur::Chaine("routeur".to_owned()))
            .expect("définition");

        // En mode Reduire : la feuille à sa valeur par défaut compte comme absente
        let diff_reduire = comparer(&a, &b, ModeDefauts::Reduire).expect("comparer");
        assert!(diff_reduire.est_vide());

        // En mode Explicite : la présence compte
        let diff_explicite = comparer(&a, &b, ModeDefauts::Explicite).expect("comparer");
        assert_eq!(diff_explicite.changements().len(), 1);
        assert_eq!(diff_explicite.changements()[0].chemin, ch_mtu);
    }

    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.3-MUST-1
    #[test]
    fn normalisation_defaut_entree_de_liste() {
        let ctx = contexte();
        let mut a = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let ch_debit =
            CheminDonnees::analyser("/test-ecarts:interface[nom='eth0']/debit").expect("chemin");
        a.definir_feuille(&ch_debit, Valeur::Uint32(1000))
            .expect("définition");

        let mut b = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let ch_nom =
            CheminDonnees::analyser("/test-ecarts:interface[nom='eth0']/nom").expect("chemin");
        b.definir_feuille(&ch_nom, Valeur::Chaine("eth0".to_owned()))
            .expect("définition");

        // En mode Reduire : debit = 1000 est retiré, seule la clé subsiste des deux côtés -> en phase
        let diff_reduire = comparer(&a, &b, ModeDefauts::Reduire).expect("comparer");
        assert!(diff_reduire.est_vide());

        // En mode Explicite : debit = 1000 est présent dans a, absent de b -> écart
        let diff_explicite = comparer(&a, &b, ModeDefauts::Explicite).expect("comparer");
        assert_eq!(diff_explicite.changements().len(), 1);
        assert_eq!(diff_explicite.changements()[0].chemin, ch_debit);
    }

    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.3-MUST-1
    #[test]
    fn normalisation_defaut_choice_cas_par_defaut() {
        let ctx = contexte();
        let mut a = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let ch_v4 = CheminDonnees::analyser("/test-ecarts:adresse-v4").expect("chemin");
        a.definir_feuille(&ch_v4, Valeur::Chaine("0.0.0.0".to_owned()))
            .expect("définition");

        let b = ArbreDonnees::nouveau(Arc::clone(&ctx));

        // En mode Reduire : la feuille du cas par défaut égale à son défaut est retirée
        let diff_reduire = comparer(&a, &b, ModeDefauts::Reduire).expect("comparer");
        assert!(diff_reduire.est_vide());

        // En mode Explicite : présent dans a, absent de b
        let diff_explicite = comparer(&a, &b, ModeDefauts::Explicite).expect("comparer");
        assert_eq!(diff_explicite.changements().len(), 1);
        assert_eq!(diff_explicite.changements()[0].chemin, ch_v4);
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_texte_lisible_chemins_avec_cles() {
        let ctx = contexte();
        let mut a = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let mut b = ArbreDonnees::nouveau(Arc::clone(&ctx));

        let ch_nom = CheminDonnees::analyser("/test-ecarts:params/nom").expect("chemin");
        a.definir_feuille(&ch_nom, Valeur::Chaine("ancien".to_owned()))
            .expect("définition");
        b.definir_feuille(&ch_nom, Valeur::Chaine("nouveau".to_owned()))
            .expect("définition");

        let d = diff(&a, &b).expect("diff");
        let rapport = RapportEcarts {
            etat: EtatSynchro::Ecart,
            difference: d,
            version_reference: Some(NumeroCommit(1)),
        };

        assert_eq!(
            rapport.texte(),
            "- /test-ecarts:params/nom = ancien\n+ /test-ecarts:params/nom = nouveau\n"
        );
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_texte_sous_arbre_cree_et_supprime() {
        let ctx = contexte();
        let a = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let mut b = ArbreDonnees::nouveau(Arc::clone(&ctx));

        let ch_debit =
            CheminDonnees::analyser("/test-ecarts:interface[nom='eth0']/debit").expect("chemin");
        b.definir_feuille(&ch_debit, Valeur::Uint32(500))
            .expect("définition");

        let d_cree = diff(&a, &b).expect("diff");
        let rapport_cree = RapportEcarts {
            etat: EtatSynchro::Ecart,
            difference: d_cree,
            version_reference: None,
        };
        assert_eq!(
            rapport_cree.texte(),
            "+ /test-ecarts:interface[nom='eth0']/nom = eth0\n+ /test-ecarts:interface[nom='eth0']/debit = 500\n"
        );

        let d_suppr = diff(&b, &a).expect("diff");
        let rapport_suppr = RapportEcarts {
            etat: EtatSynchro::Ecart,
            difference: d_suppr,
            version_reference: None,
        };
        assert_eq!(
            rapport_suppr.texte(),
            "- /test-ecarts:interface[nom='eth0']/nom = eth0\n- /test-ecarts:interface[nom='eth0']/debit = 500\n"
        );
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_texte_conteneur_presence_vide() {
        let ctx = contexte();
        let a = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let mut b = ArbreDonnees::nouveau(Arc::clone(&ctx));

        let ch_cont = CheminDonnees::analyser("/test-ecarts:conteneur-presence").expect("chemin");
        b.creer(&ch_cont).expect("presence");

        let d = diff(&a, &b).expect("diff");
        let rapport = RapportEcarts {
            etat: EtatSynchro::Ecart,
            difference: d,
            version_reference: None,
        };
        assert_eq!(rapport.texte(), "+ /test-ecarts:conteneur-presence\n");
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_texte_deplacement_position() {
        let pos1 = Position::Premier;
        let pos2 = Position::Dernier;
        let pos3 = Position::Avant(Predicat::Cles(vec![("id".to_owned(), "1".to_owned())]));
        let pos4 = Position::Apres(Predicat::Valeur("val".to_owned()));
        let pos5 = Position::Avant(Predicat::Cles(vec![("k".to_owned(), "a'b".to_owned())]));

        assert_eq!(formater_position(&pos1), "premier");
        assert_eq!(formater_position(&pos2), "dernier");
        assert_eq!(formater_position(&pos3), "avant [id='1']");
        assert_eq!(formater_position(&pos4), "apres [.='val']");
        assert_eq!(formater_position(&pos5), "avant [k=\"a'b\"]");
    }

    // Test unitaire interne : contrat nos-data de comparaison entre schémas identiques uniquement.
    // exigence: BRIEF-TEST-1
    #[test]
    fn comparer_schemas_differents() {
        let ctx1 = contexte();
        let yang2 = r#"module test-autre { yang-version 1.1; namespace "urn:autre"; prefix ta; container c { leaf x { type string; } } }"#;
        let constructeur2 = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang2, FormatSource::Yang)
            .expect("syntaxe");
        let ctx2 = Arc::new(constructeur2.compiler().expect("compilation"));

        let a = ArbreDonnees::nouveau(ctx1);
        let b = ArbreDonnees::nouveau(ctx2);

        let res = comparer(&a, &b, ModeDefauts::Reduire);
        assert!(matches!(res, Err(ErreurDonnees::SchemaDifferent { .. })));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-06
    #[tokio::test]
    async fn verifier_ecarts_sur_session_inconnu() {
        let magasin = Magasin::en_memoire().expect("magasin");
        let ctx = contexte();
        let mut session = SessionMock::nouveau(Vec::new());
        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "profil-test",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        let res = verifier_ecarts_sur_session(&mut session, &eq, None, &ctx, &magasin).await;
        assert!(matches!(
            res,
            Err(ErreurEquipement::EquipementInconnu { .. })
        ));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-04
    #[tokio::test]
    async fn verifier_ecarts_sur_session_jamais_synchronise() {
        let magasin = Magasin::en_memoire().expect("magasin");
        let ctx = contexte();
        let mut session = SessionMock::nouveau(Vec::new());
        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "profil-test",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventaire::sur(&magasin)
            .ajouter(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Horodatage(100),
            )
            .expect("ajouter");

        let rapport = verifier_ecarts_sur_session(&mut session, &eq, None, &ctx, &magasin)
            .await
            .expect("succès");
        assert_eq!(rapport.etat, EtatSynchro::JamaisSynchronise);
        assert!(rapport.difference.est_vide());
        assert!(rapport.version_reference.is_none());
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn verifier_ecarts_sur_session_sans_reglages() {
        let magasin = Magasin::en_memoire().expect("magasin");
        let ctx = contexte();
        let mut session = SessionMock::nouveau(Vec::new());
        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "profil-test",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventaire::sur(&magasin)
            .ajouter(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Horodatage(100),
            )
            .expect("ajouter");

        let arbre = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let diff_vide = diff(&arbre, &arbre).expect("diff");
        let mut tx = magasin.ecriture().expect("tx");
        tx.ajouter(nos_store::moteur::ChangementEquipement::Config {
            equipement: eq.id.clone(),
            base: None,
            difference: diff_vide,
        })
        .expect("config");
        tx.valider("alice".to_owned(), "synchro".to_owned(), Horodatage(101))
            .expect("commit");

        // session.reglages() est None et l'argument reglages est None -> ProfilIncompatible
        let res = verifier_ecarts_sur_session(&mut session, &eq, None, &ctx, &magasin).await;
        assert!(matches!(
            res,
            Err(ErreurEquipement::ProfilIncompatible { .. })
        ));
    }

    // Test unitaire interne : priorité aux réglages de la session en cas de discordance d'arguments.
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn verifier_ecarts_sur_session_reglages_differents_priorite_session() {
        let magasin = Magasin::en_memoire().expect("magasin");
        let ctx = contexte();
        let reglages1 = reglages_test();
        let mut reglages2 = reglages_test();
        reglages2.valider = true;

        let mut session = SessionMock::nouveau(b"<params xmlns=\"urn:test:ecarts\"/>".to_vec());
        session.reglages = Some(reglages1.clone());

        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "profil-test",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventaire::sur(&magasin)
            .ajouter(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Horodatage(100),
            )
            .expect("ajouter");

        let arbre = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let diff_vide = diff(&arbre, &arbre).expect("diff");
        let mut tx = magasin.ecriture().expect("tx");
        tx.ajouter(nos_store::moteur::ChangementEquipement::Config {
            equipement: eq.id.clone(),
            base: None,
            difference: diff_vide,
        })
        .expect("config");
        tx.valider("alice".to_owned(), "synchro".to_owned(), Horodatage(101))
            .expect("commit");

        let rapport =
            verifier_ecarts_sur_session(&mut session, &eq, Some(&reglages2), &ctx, &magasin)
                .await
                .expect("succès");
        assert_eq!(rapport.etat, EtatSynchro::EnPhase);
    }

    // Test unitaire interne : non-régression robustesse à la fermeture de session.
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn verifier_ecarts_connecteur_fermeture_erreur_ne_bloque_pas() {
        let magasin = Magasin::en_memoire().expect("magasin");
        let ctx = contexte();
        let reglages = reglages_test();

        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "profil-test",
            SourceIdentifiants::Environnement {
                utilisateur: "USER".to_owned(),
                mot_de_passe: "USER".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventaire::sur(&magasin)
            .ajouter(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Horodatage(100),
            )
            .expect("ajouter");

        let arbre = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let diff_vide = diff(&arbre, &arbre).expect("diff");
        let mut tx = magasin.ecriture().expect("tx");
        tx.ajouter(nos_store::moteur::ChangementEquipement::Config {
            equipement: eq.id.clone(),
            base: None,
            difference: diff_vide,
        })
        .expect("config");
        tx.valider("alice".to_owned(), "synchro".to_owned(), Horodatage(101))
            .expect("commit");

        let session = SessionMock {
            reponse_config: b"<params xmlns=\"urn:test:ecarts\"/>".to_vec(),
            reglages: Some(reglages.clone()),
            capacites: Capacites::default(),
            fermeture_ok: false, // Échec de fermeture
        };
        let connecteur = ConnecteurMock {
            session: std::sync::Mutex::new(Some(session)),
            erreur_ouverture: false,
        };

        let rapport = verifier_ecarts(&connecteur, &eq, Some(&reglages), &ctx, &magasin)
            .await
            .expect("succès malgré l'échec de fermeture");
        assert_eq!(rapport.etat, EtatSynchro::EnPhase);
    }

    struct SessionAvecHook {
        reponse_config: Vec<u8>,
        reglages: Option<ReglagesEffectifs>,
        capacites: Capacites,
        action_lecture: Option<Box<dyn FnOnce() + Send>>,
    }

    impl SessionEquipement for SessionAvecHook {
        fn capacites(&self) -> &Capacites {
            &self.capacites
        }

        fn est_utilisable(&self) -> bool {
            true
        }

        fn reglages(&self) -> Option<&ReglagesEffectifs> {
            self.reglages.as_ref()
        }

        async fn lire_config(
            &mut self,
            _source: IdDatastore,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            if let Some(action) = self.action_lecture.take() {
                action();
            }
            Ok(self.reponse_config.clone())
        }

        async fn lire_etat(
            &mut self,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn obtenir_schema(
            &mut self,
            _module: &str,
            _revision: Option<&str>,
            _format: &str,
        ) -> Result<String, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn editer(
            &mut self,
            _cible: IdDatastore,
            _contenu: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn verrouiller(&mut self, _datastore: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn deverrouiller(&mut self, _datastore: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn valider(&mut self, _datastore: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }

        async fn fermer(self) -> Result<(), ErreurConnexion> {
            Ok(())
        }
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn verifier_ecarts_instantane_unique_version_rendue_egale_version_comparee() {
        let magasin = Arc::new(Magasin::en_memoire().expect("magasin"));
        let ctx = contexte();
        let reglages = reglages_test();

        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "profil-test",
            SourceIdentifiants::Environnement {
                utilisateur: "USER".to_owned(),
                mot_de_passe: "USER".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventaire::sur(&magasin)
            .ajouter(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Horodatage(100),
            )
            .expect("ajouter");

        // Commit 1 (version 1) : configuration initiale avec nom = "initial"
        let ch_nom = CheminDonnees::analyser("/test-ecarts:params/nom").expect("chemin");
        let mut arbre_v1 = ArbreDonnees::nouveau(Arc::clone(&ctx));
        arbre_v1
            .definir_feuille(&ch_nom, Valeur::Chaine("initial".to_owned()))
            .expect("feuille");

        let diff_v1 = diff(&ArbreDonnees::nouveau(Arc::clone(&ctx)), &arbre_v1).expect("diff");
        let mut tx1 = magasin.ecriture().expect("tx1");
        tx1.ajouter(nos_store::moteur::ChangementEquipement::Config {
            equipement: eq.id.clone(),
            base: None,
            difference: diff_v1,
        })
        .expect("config");
        let commit1 = tx1
            .valider(
                "alice".to_owned(),
                "commit initial".to_owned(),
                Horodatage(101),
            )
            .expect("commit 1");

        // Pendant la lecture de l'équipement, un commit concurrent (commit 2) modifie la config en magasin
        let magasin_clone = Arc::clone(&magasin);
        let eq_id_clone = eq.id.clone();
        let ctx_clone = Arc::clone(&ctx);
        let commit1_num = commit1;

        let mut session = SessionAvecHook {
            reponse_config: b"<params xmlns=\"urn:test:ecarts\"><nom>initial</nom></params>"
                .to_vec(),
            reglages: Some(reglages.clone()),
            capacites: Capacites::default(),
            action_lecture: Some(Box::new(move || {
                let mut arbre_v2 = ArbreDonnees::nouveau(Arc::clone(&ctx_clone));
                let ch_nom_concurrent =
                    CheminDonnees::analyser("/test-ecarts:params/nom").expect("chemin");
                arbre_v2
                    .definir_feuille(&ch_nom_concurrent, Valeur::Chaine("concurrent".to_owned()))
                    .expect("feuille");
                let mut arbre_base = ArbreDonnees::nouveau(Arc::clone(&ctx_clone));
                arbre_base
                    .definir_feuille(&ch_nom_concurrent, Valeur::Chaine("initial".to_owned()))
                    .expect("feuille");
                let diff_v2 = diff(&arbre_base, &arbre_v2).expect("diff");

                let mut tx2 = magasin_clone.ecriture().expect("tx2");
                tx2.ajouter(nos_store::moteur::ChangementEquipement::Config {
                    equipement: eq_id_clone,
                    base: Some(commit1_num),
                    difference: diff_v2,
                })
                .expect("config concurrent");
                tx2.valider(
                    "bob".to_owned(),
                    "commit concurrent".to_owned(),
                    Horodatage(102),
                )
                .expect("commit 2");
            })),
        };

        // L'équipement renvoie "initial" (égal à la copie du commit 1).
        // Grâce à l'instantané unique chargé au départ :
        // - la copie comparée est celle de la version 1 ("initial") ;
        // - la version_reference retournée est la version 1 ;
        // - le rapport est en phase (car l'équipement a aussi "initial").
        // Si le magasin avait été relu après, il aurait comparé avec "concurrent" (version 2) et trouvé un écart !
        let rapport = verifier_ecarts_sur_session(&mut session, &eq, None, &ctx, &magasin)
            .await
            .expect("succès");

        assert_eq!(rapport.version_reference, Some(commit1));
        assert_eq!(rapport.etat, EtatSynchro::EnPhase);
        assert!(rapport.en_phase());
        assert!(rapport.difference.est_vide());
    }
}
