//! Modèles et lecture de la config d'un équipement : l'équivalent J1 de `sync-from` (contrat WP105).
//!
//! `sync-from` lit la config de l'équipement et **remplace** la copie gardée par l'outil
//! (`NSO-DEVICE-SYNCFROM-01`), pour un équipement désigné par son nom (`NSO-DEVICE-SYNCFROM-02`) ;
//! le résultat dit, par équipement, si la synchronisation a réussi, ce qu'elle a changé ou pourquoi
//! elle a échoué (`NSO-DEVICE-SYNCFROM-03`). M5 ne parle à l'équipement qu'à travers les traits
//! `Connecteur` et `SessionEquipement` de `nos-connect`, et au stockage qu'à travers `Magasin`.
//!
//! ## Séquence de `synchroniser_depuis`
//!
//! 1. L'équipement doit avoir une fiche dans le magasin, sinon `EquipementInconnu` **sans
//!    connexion**.
//! 2. `Inventaire::cible_ssh` (variables d'environnement lues ici), `Connecteur::ouvrir`.
//! 3. [`synchroniser_sur_session`] (étapes 4 à 7) ; l'étape 8 (fermeture) est à `synchroniser_depuis`.
//! 4. Réglages : si la session en a (`session.reglages()`, calculés depuis le `<hello>`), ce sont
//!    **eux** qui servent ; ceux de l'argument ne servent que si la session n'en a pas ; si les deux
//!    existent et diffèrent, un `tracing::warn!` (sans contenu de config ni secret) le signale ; si
//!    aucun n'existe, `ProfilIncompatible`.
//! 5. Lecture de la copie gardée **et de sa version** (`Magasin::lire_config` dans un instantané),
//!    **avant** toute lecture de l'équipement (comme `verifier_ecarts`) : la version lue est la
//!    `base` du commit.
//! 6. [`lire_config_equipement`] : un seul `get-config` du datastore `running` (instantané cohérent
//!    de la config), puis décodage. `diff(gardée, lue)` (`gardée` = arbre vide sans copie).
//! 7. Écriture dans **un seul** commit (copie, version et fiche ensemble ; en cas d'erreur, rien
//!    n'est écrit) : `Magasin::ecriture()`, relecture de la fiche, `ajouter` de
//!    `[Fiche Some(f'), Config { base, difference }]`, `valider` (un seul commit). `f'` est la fiche **relue dans la
//!    transaction d'écriture** (pas l'argument `eq`, qui peut être périmé) dont `capacites` est
//!    remplacée par les URI du `<hello>`, telles que M6 les rend (aucun contrôle : une
//!    synchronisation réussie ne peut pas échouer sur une capacité). Le message est `sync-from <id> :
//!    <crées> créé(s), <supprimés> supprimé(s), <modifiés> modifié(s), <déplacés> déplacé(s)`.
//!    Selon ce qui a changé : config changée (ou première copie) → commit `[Fiche?, Config]` (la
//!    fiche n'est incluse que si ses capacités changent) ; **capacités changées sans différence de
//!    config → commit de fiche seul**, message `inventaire : capacités de <id>` (`inchange == true`, `version` = ce commit) ; **rien de changé
//!    → aucun commit**.
//! 8. `synchroniser_depuis` ferme la session (`fermer`) **après** l'étape 7, et aussi en cas
//!    d'erreur à n'importe quelle étape ; une erreur de fermeture est journalisée
//!    (`tracing::warn!`, nom de l'équipement et erreur, jamais de contenu) et ne remplace jamais le
//!    résultat ni l'erreur d'origine.
//!
//! La connexion est ouverte puis fermée à chaque appel de `synchroniser_depuis` (permis en J1).
//! Les opérations du magasin sont synchrones : M5 les appelle directement dans ses `async fn`
//! (appels bloquants courts) ; l'appelant fournit un runtime tokio multi-fil. `Inventaire::memoriser_capacites`
//! reste utile quand on charge les modèles sans synchroniser (`charger-modeles`) : l'appeler après
//! `charger_modeles` pour que `Equipement::reglages_hors_ligne` fonctionne.
//!
//! ## Règles de remplacement
//!
//! - **Remplacement, pas fusion** : la copie après synchronisation est exactement la config lue ;
//!   un nœud présent seulement dans l'ancienne copie disparaît (`appliquer(diff(a, b))` donne `b`,
//!   invariant I7 de `nos-data`).
//! - Une config lue **vide** alors que la copie est remplie est **acceptée** : la vérité de
//!   l'équipement prime, la copie est vidée et le journal garde l'ancienne (écrit et testé).
//! - Différence vide, copie existante, capacités identiques : aucun commit, `inchange == true`,
//!   `version == None`.
//! - Aucune copie : un commit est **toujours** écrit, même si la config lue est vide
//!   (`Config { base: None }` à différence vide sur un équipement sans config crée une config vide :
//!   précision ajoutée au contrat `nos-store`) ; `inchange == false`. Test attendu :
//!   `synchro_config_vide_premiere_fois`.
//! - La copie est comparée sur les arbres de `nos-data`, jamais sur du texte XML.
//! - Aucun nœud inconnu n'est toléré : le décodage utilise `Inconnus::Rejeter` (recommandation du
//!   contrat `nos-data` pour toute synchronisation : un élément ignoré est une donnée perdue en
//!   silence). Un élément hors schéma donne [`ErreurEquipement::Donnees`] qui porte son chemin
//!   (`ErreurDonnees::chemin()`), et rien n'est écrit. Le filtre de lecture limite déjà la
//!   lecture aux racines du profil. Risque noté pour WP128 : `anydata`, `anyxml` et les
//!   augmentations exclues du profil seront rejetés.
//! - Les nœuds marqués `wd:default` (mode `report-all-tagged`) sont lus puis **retirés** de la copie
//!   (`forme_explicite`) : la copie ne contient jamais de marque. Écart assumé et écrit : la copie
//!   ne reflète pas ces nœuds ; la comparaison des écarts les traite comme des défauts de toute façon.
//! - Copie écrite avec un autre jeu de modèles (empreinte différente) : **refus**,
//!   `Stockage { SchemaIncompatible }` ; rien n'est converti ni remplacé. Seul remède en J1 :
//!   `retirer`, `ajouter`, `sync-from` (le journal reste). La conversion par `revalider_dans` est
//!   renvoyée à J2.
//! - Les modules qui lisent la copie après une synchronisation (M4 : `preparer_plan`, WP106 et
//!   WP124) doivent relire la config par [`lire_config_equipement`] ou `Magasin::lire_config` ;
//!   `RapportSynchro` ne porte pas l'arbre.
//! - Une coupure en cours de lecture laisse le dernier commit inchangé (test attendu :
//!   « coupure en cours de lecture : dernier commit inchangé »).
//!
//! ## Erreurs de la lecture
//!
//! | Cause | Variante |
//! |---|---|
//! | trame cassée, délai, `<rpc-error>`, réseau, échec de `get-schema` | `Connexion` |
//! | XML valide mais invalide pour le schéma, élément hors schéma | `Donnees` |
//! | module de `depart` du profil absent de l'équipement | `ProfilIncompatible` |
//! | import non résolu à la compilation des modèles | `Modeles` |
//!
//! ## Premier contact
//!
//! Les modèles se chargent sur une session ouverte ([`charger_modeles`]) ; le schéma qui en sort est
//! ensuite passé à [`synchroniser_sur_session`] sur **la même session** (une seule connexion). Avec
//! `synchroniser_depuis`, le schéma est connu d'avance : l'appelant l'a chargé par une session
//! précédente.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_connect::netconf_client::{Connecteur, SessionEquipement};
//! use nos_connect::profil::ProfilEquipement;
//! use nos_connect::schemas::CacheSchemas;
//! use nos_devices::inventaire::Inventaire;
//! use nos_devices::synchro::{charger_modeles, synchroniser_sur_session};
//! use nos_store::moteur::{Horodatage, Magasin};
//!
//! # async fn exemple<C: Connecteur>(
//! #     connecteur: &C, magasin: &Magasin, profil: &ProfilEquipement, mut cache: CacheSchemas,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let inventaire = Inventaire::sur(magasin);
//! let r1 = inventaire.obtenir(&"r1".parse()?)?.ok_or("r1 inconnu")?;
//! let mut session = connecteur.ouvrir(&Inventaire::cible_ssh(&r1)?, None).await?;
//! let schema = charger_modeles(&r1.id, &mut session, profil, &mut cache).await?;
//! let rapport = synchroniser_sur_session(
//!     &mut session, &r1, None, &schema, magasin, "alice", Horodatage(1_700_000_000_000),
//! ).await?;
//! println!("inchangé : {}", rapport.inchange);
//! session.fermer().await?;
//! # Ok(()) }
//! ```

use std::sync::Arc;
use std::time::Duration;

use nos_connect::netconf_client::{Connecteur, Filtre, SessionEquipement};
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_connect::schemas::CacheSchemas;
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_data::defauts::{ModeDefauts, forme_explicite};
use nos_data::diff::{ResumeDifference, diff};
use nos_store::moteur::{ChangementEquipement, Horodatage, IdEquipement, Magasin, NumeroCommit};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang};

use crate::erreurs::ErreurEquipement;
use crate::inventaire::{Equipement, Inventaire, decoder_fiche, encoder_fiche};

/// Charge les modèles YANG d'un équipement et compile le contexte de schéma
/// (`NSO-DEVICE-SCHEMAS-03`, `NSO-DEVICE-SCHEMAS-04`, `NSO-DEVICE-SCHEMAS-08`).
///
/// Séquence : `schemas::lire_bibliotheque(session)` (YANG library, sinon `modules-state`, complétée
/// par les capacités du `<hello>`) ; `profil.appliquer_selection(&mut jeu)` ;
/// `cache.remplir(session, &jeu)` (les modules absents du cache sont téléchargés par `get-schema`,
/// une fois chacun) ; `ConstructeurContexte::depuis_jeu(&jeu, &*cache)?.compiler()`. Le résultat est
/// déterministe : mêmes modules annoncés, même empreinte. Cache déjà plein : aucun `get-schema`.
///
/// `equipement` ne sert qu'à nommer l'équipement dans les erreurs (paramètre ajouté au contrat
/// de la spec).
///
/// # Erreurs
///
/// Erreur de `nos-connect` : [`ErreurEquipement::depuis_connexion`] (donc
/// [`ErreurEquipement::ProfilIncompatible`] pour un profil dont `depart` ne correspond à aucun
/// module). Erreur de compilation : [`ErreurEquipement::Modeles`].
///
/// ```no_run
/// # use nos_connect::{netconf_client::SessionEquipement, profil::ProfilEquipement, schemas::CacheSchemas};
/// # use nos_store::moteur::IdEquipement;
/// # async fn exemple<S: SessionEquipement>(id: IdEquipement, session: &mut S, profil: ProfilEquipement, mut cache: CacheSchemas)
/// #     -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let schema = nos_devices::synchro::charger_modeles(&id, session, &profil, &mut cache).await?;
/// println!("{}", schema.empreinte());
/// # Ok(()) }
/// ```
pub async fn charger_modeles<S: SessionEquipement>(
    equipement: &IdEquipement,
    session: &mut S,
    profil: &ProfilEquipement,
    cache: &mut CacheSchemas,
) -> Result<Arc<ContexteYang>, ErreurEquipement> {
    let mut jeu = nos_connect::schemas::lire_bibliotheque(session)
        .await
        .map_err(|e| ErreurEquipement::depuis_connexion(equipement.clone(), e))?;

    profil
        .appliquer_selection(&mut jeu)
        .map_err(|e| ErreurEquipement::depuis_connexion(equipement.clone(), e))?;

    cache
        .remplir(session, &jeu)
        .await
        .map_err(|e| ErreurEquipement::depuis_connexion(equipement.clone(), e))?;

    let constructeur =
        ConstructeurContexte::depuis_jeu(&jeu, cache).map_err(|e| ErreurEquipement::Modeles {
            equipement: equipement.clone(),
            source: e,
        })?;

    let schema = constructeur
        .compiler()
        .map_err(|e| ErreurEquipement::Modeles {
            equipement: equipement.clone(),
            source: e,
        })?;

    Ok(Arc::new(schema))
}

/// Construit le filtre de lecture : **un seul** `Filtre::SousArbre` qui concatène, dans l'ordre et
/// sans séparateur, les octets de `reglages.filtres_lecture` (une racine par entrée). Un seul
/// `get-config` lit donc toutes les racines du profil dans le même instantané.
///
/// # Erreurs
///
/// [`ErreurEquipement::ProfilIncompatible`] si `filtres_lecture` est vide (un filtre vide ne
/// retient rien, RFC 6241 §6.4.2 : on refuse plutôt que de « synchroniser » une config vide).
///
/// ```no_run
/// # use nos_connect::profil::ReglagesEffectifs;
/// # use nos_store::moteur::IdEquipement;
/// # fn exemple(id: &IdEquipement, reglages: &ReglagesEffectifs) -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let _filtre = nos_devices::synchro::construire_filtre(id, reglages)?;
/// # Ok(()) }
/// ```
pub fn construire_filtre(
    equipement: &IdEquipement,
    reglages: &ReglagesEffectifs,
) -> Result<Filtre, ErreurEquipement> {
    if reglages.filtres_lecture.is_empty() {
        return Err(ErreurEquipement::ProfilIncompatible {
            equipement: equipement.clone(),
            raison: "la liste des filtres de lecture du profil est vide".to_owned(),
        });
    }

    let mut octets = Vec::new();
    for f in &reglages.filtres_lecture {
        octets.extend_from_slice(f.as_bytes());
    }

    Ok(Filtre::SousArbre(octets))
}

/// Lit la config de l'équipement : `get-config` du datastore `running` avec le filtre de
/// [`construire_filtre`], puis `decoder_xml` en portée `Config` avec `Inconnus::Rejeter` (voir les
/// règles du module). `attribut_defaut` vaut `true` seulement si `reglages.mode_defauts` est
/// `RapporterToutMarque`, et les nœuds marqués sont alors retirés (`forme_explicite`). Le résultat
/// ne contient aucune marque. Un `get-config` sans donnée rend un arbre vide.
///
/// Ne touche pas au stockage. `equipement` ne sert qu'à nommer l'équipement dans les erreurs.
///
/// # Erreurs
///
/// [`ErreurEquipement::Connexion`] (réseau, `<rpc-error>`, délai…) ;
/// [`ErreurEquipement::Donnees`] (XML mal formé, élément hors schéma avec son chemin, valeur
/// invalide) ; [`ErreurEquipement::ProfilIncompatible`] (filtre vide).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::{netconf_client::SessionEquipement, profil::ReglagesEffectifs};
/// # use nos_store::moteur::IdEquipement;
/// # use nos_yang::contexte::ContexteYang;
/// # async fn exemple<S: SessionEquipement>(id: IdEquipement, session: &mut S, reglages: ReglagesEffectifs, schema: Arc<ContexteYang>)
/// #     -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let lue = nos_devices::synchro::lire_config_equipement(&id, session, &reglages, &schema).await?;
/// println!("{} nœuds", lue.taille());
/// # Ok(()) }
/// ```
pub async fn lire_config_equipement<S: SessionEquipement>(
    equipement: &IdEquipement,
    session: &mut S,
    reglages: &ReglagesEffectifs,
    schema: &Arc<ContexteYang>,
) -> Result<ArbreDonnees, ErreurEquipement> {
    let filtre = construire_filtre(equipement, reglages)?;

    let octets = session
        .lire_config(IdDatastore::Running, Some(&filtre))
        .await
        .map_err(|e| ErreurEquipement::depuis_connexion(equipement.clone(), e))?;

    if octets.is_empty() || octets.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(ArbreDonnees::nouveau(Arc::clone(schema)));
    }

    let mut options = OptionsDecodage::default();
    if matches!(reglages.mode_defauts, ModeDefauts::RapporterToutMarque) {
        options.attribut_defaut = true;
    }

    let mut arbre =
        decoder_xml(schema, &octets, &options).map_err(|e| ErreurEquipement::Donnees {
            equipement: equipement.clone(),
            source: e,
        })?;

    if matches!(reglages.mode_defauts, ModeDefauts::RapporterToutMarque) {
        arbre = forme_explicite(&arbre);
    }

    Ok(arbre)
}

/// Résultat d'une synchronisation (`NSO-DEVICE-SYNCFROM-03`). Un échec est une
/// [`ErreurEquipement`], pas un rapport.
///
/// ```
/// use nos_devices::synchro::RapportSynchro;
/// use nos_data::diff::ResumeDifference;
/// use std::time::Duration;
///
/// let r = RapportSynchro {
///     version: None,
///     inchange: true,
///     changements: ResumeDifference::default(),
///     taille: 0,
///     duree: Duration::ZERO,
///     capacites: Vec::new(),
/// };
/// assert!(r.inchange);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RapportSynchro {
    /// Commit écrit par cette synchronisation ; `None` si rien n'a changé (ni config, ni
    /// capacités). Un commit de fiche seul (capacités changées, config identique) donne
    /// `inchange == true` et `version == Some(..)`.
    pub version: Option<NumeroCommit>,
    /// `true` si la config lue est égale à la copie gardée (la config n'a pas changé).
    pub inchange: bool,
    /// Ce qui a changé dans la copie (compteurs de `Difference::resume`).
    pub changements: ResumeDifference,
    /// Nombre de nœuds de la config lue (`ArbreDonnees::taille`).
    pub taille: usize,
    /// Durée de la synchronisation, de l'ouverture (ou du début de la lecture, pour
    /// `synchroniser_sur_session`) à la fin de l'écriture.
    pub duree: Duration,
    /// URI du `<hello>` de la session (`Capacites::toutes`, ordre reçu), déjà écrites dans la fiche
    /// par le commit de la synchronisation quand elles ont changé (étape 7 du module).
    pub capacites: Vec<String>,
}

/// `sync-from` sur une session déjà ouverte : étapes 4 à 7 de la documentation du module.
/// La session n'est pas fermée (c'est à l'appelant). Les réglages de la session priment sur
/// `reglages` ; celui-ci sert si la session n'en a pas (`warn` s'ils diffèrent).
///
/// # Erreurs
///
/// [`ErreurEquipement::EquipementInconnu`] (pas de fiche, rien n'est lu) ;
/// [`ErreurEquipement::ProfilIncompatible`] (aucun réglage disponible) ;
/// toutes celles de [`lire_config_equipement`] ; [`ErreurEquipement::Stockage`]
/// (`SchemaIncompatible`, `BaseObsolete` si une autre écriture a changé la copie entre la lecture
/// et le commit, `Moteur`…). Le futur est annulable : s'il est abandonné avant l'écriture, rien n'est
/// écrit (l'écriture est un seul commit).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::SessionEquipement;
/// # use nos_devices::inventaire::Equipement;
/// # use nos_store::moteur::{Horodatage, Magasin};
/// # use nos_yang::contexte::ContexteYang;
/// # async fn exemple<S: SessionEquipement>(session: &mut S, eq: Equipement, schema: Arc<ContexteYang>, magasin: Magasin)
/// #     -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let rapport = nos_devices::synchro::synchroniser_sur_session(
///     session, &eq, None, &schema, &magasin, "alice", Horodatage(1),
/// ).await?;
/// println!("inchangé : {}", rapport.inchange);
/// # Ok(()) }
/// ```
pub async fn synchroniser_sur_session<S: SessionEquipement>(
    session: &mut S,
    eq: &Equipement,
    reglages: Option<&ReglagesEffectifs>,
    schema: &Arc<ContexteYang>,
    magasin: &Magasin,
    auteur: &str,
    horodatage: Horodatage,
) -> Result<RapportSynchro, ErreurEquipement> {
    let debut = std::time::Instant::now();

    // 1. Vérifie la présence de la fiche dans le magasin
    if magasin
        .lire_fiche(&eq.id)
        .map_err(|e| ErreurEquipement::Stockage {
            equipement: eq.id.clone(),
            source: e,
        })?
        .is_none()
    {
        return Err(ErreurEquipement::EquipementInconnu { id: eq.id.clone() });
    }

    // 4. Détermine les réglages effectifs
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

    // 5. Lecture de la copie gardée et de sa version AVANT toute lecture de l'équipement
    let copie_gardee =
        magasin
            .lire_config(&eq.id, schema)
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: eq.id.clone(),
                source: e,
            })?;

    let arbre_vide;
    let (base_version, ref_arbre_gardee) = match &copie_gardee {
        Some(c) => (Some(c.version), &c.arbre),
        None => {
            arbre_vide = ArbreDonnees::nouveau(Arc::clone(schema));
            (None, &arbre_vide)
        }
    };

    // 6. Lecture et décodage de la configuration de l'équipement
    let arbre_lue = lire_config_equipement(&eq.id, session, &effectifs, schema).await?;
    let difference = diff(ref_arbre_gardee, &arbre_lue).map_err(|e| ErreurEquipement::Donnees {
        equipement: eq.id.clone(),
        source: e,
    })?;
    let resume = difference.resume();

    let capacites_hello = session.capacites().toutes.clone();
    let config_doit_etre_ecrite = copie_gardee.is_none() || !difference.est_vide();
    let inchange = copie_gardee.is_some() && difference.est_vide();

    // 7. Écriture atomique dans un seul commit
    let mut tx = magasin.ecriture().map_err(|e| ErreurEquipement::Stockage {
        equipement: eq.id.clone(),
        source: e,
    })?;

    let octets_fiche = match magasin
        .lire_fiche(&eq.id)
        .map_err(|e| ErreurEquipement::Stockage {
            equipement: eq.id.clone(),
            source: e,
        })? {
        Some(f) => f,
        None => {
            return Err(ErreurEquipement::EquipementInconnu { id: eq.id.clone() });
        }
    };

    let mut fiche_relue = decoder_fiche(&eq.id, &octets_fiche)?;
    let capacites_changees = fiche_relue.capacites != capacites_hello;

    let version = if config_doit_etre_ecrite {
        if capacites_changees {
            fiche_relue.capacites = capacites_hello.clone();
            let nouvelle_fiche = encoder_fiche(&fiche_relue);
            tx.ajouter(ChangementEquipement::Fiche {
                equipement: eq.id.clone(),
                fiche: Some(nouvelle_fiche),
            })
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: eq.id.clone(),
                source: e,
            })?;
        }
        tx.ajouter(ChangementEquipement::Config {
            equipement: eq.id.clone(),
            base: base_version,
            difference,
        })
        .map_err(|e| ErreurEquipement::Stockage {
            equipement: eq.id.clone(),
            source: e,
        })?;

        let message = format!(
            "sync-from {} : {} créé(s), {} supprimé(s), {} modifié(s), {} déplacé(s)",
            eq.id, resume.crees, resume.supprimes, resume.modifies, resume.deplaces
        );
        let num = tx
            .valider(auteur.to_owned(), message, horodatage)
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: eq.id.clone(),
                source: e,
            })?;
        Some(num)
    } else if capacites_changees {
        fiche_relue.capacites = capacites_hello.clone();
        let nouvelle_fiche = encoder_fiche(&fiche_relue);
        tx.ajouter(ChangementEquipement::Fiche {
            equipement: eq.id.clone(),
            fiche: Some(nouvelle_fiche),
        })
        .map_err(|e| ErreurEquipement::Stockage {
            equipement: eq.id.clone(),
            source: e,
        })?;

        let message = format!("inventaire : capacités de {}", eq.id);
        let num = tx
            .valider(auteur.to_owned(), message, horodatage)
            .map_err(|e| ErreurEquipement::Stockage {
                equipement: eq.id.clone(),
                source: e,
            })?;
        Some(num)
    } else {
        None
    };

    Ok(RapportSynchro {
        version,
        inchange,
        changements: resume,
        taille: arbre_lue.taille(),
        duree: debut.elapsed(),
        capacites: capacites_hello,
    })
}

/// `sync-from` d'un équipement : ouvre une session, appelle [`synchroniser_sur_session`], puis ferme
/// la session **après** le commit, y compris en cas d'erreur (étapes 1 à 8 de la documentation du
/// module). L'événement `tracing` de niveau `info`
/// `sync-from terminé` porte `equipement`, `version`, `taille` et `duree_ms` ; jamais de contenu de
/// config ni de secret.
///
/// # Erreurs
///
/// Celles de [`synchroniser_sur_session`], plus [`ErreurEquipement::IdentifiantsAbsents`] et
/// [`ErreurEquipement::Connexion`] pour l'ouverture (équipement injoignable, clé d'hôte refusée,
/// authentification refusée). En cas d'erreur, la copie et l'historique sont inchangés.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::Connecteur;
/// # use nos_devices::inventaire::Equipement;
/// # use nos_store::moteur::{Horodatage, Magasin};
/// # use nos_yang::contexte::ContexteYang;
/// # async fn exemple<C: Connecteur>(connecteur: &C, eq: Equipement, schema: Arc<ContexteYang>, magasin: Magasin)
/// #     -> Result<(), nos_devices::erreurs::ErreurEquipement> {
/// let rapport = nos_devices::synchro::synchroniser_depuis(
///     connecteur, &eq, None, &schema, &magasin, "alice", Horodatage(1),
/// ).await?;
/// println!("{:?}", rapport.changements);
/// # Ok(()) }
/// ```
pub async fn synchroniser_depuis<C: Connecteur>(
    connecteur: &C,
    eq: &Equipement,
    reglages: Option<&ReglagesEffectifs>,
    schema: &Arc<ContexteYang>,
    magasin: &Magasin,
    auteur: &str,
    horodatage: Horodatage,
) -> Result<RapportSynchro, ErreurEquipement> {
    let fiche = magasin
        .lire_fiche(&eq.id)
        .map_err(|e| ErreurEquipement::Stockage {
            equipement: eq.id.clone(),
            source: e,
        })?;
    if fiche.is_none() {
        return Err(ErreurEquipement::EquipementInconnu { id: eq.id.clone() });
    }

    let cible = Inventaire::cible_ssh(eq)?;
    let mut session = connecteur
        .ouvrir(&cible, None)
        .await
        .map_err(|e| ErreurEquipement::depuis_connexion(eq.id.clone(), e))?;

    let resultat = synchroniser_sur_session(
        &mut session,
        eq,
        reglages,
        schema,
        magasin,
        auteur,
        horodatage,
    )
    .await;

    if let Err(e) = session.fermer().await {
        tracing::warn!(
            equipement = %eq.id,
            erreur = %e,
            "échec de la fermeture de session NETCONF"
        );
    }

    if let Ok(ref rapport) = resultat {
        tracing::info!(
            equipement = %eq.id,
            version = ?rapport.version,
            taille = rapport.taille,
            duree_ms = rapport.duree.as_millis() as u64,
            "sync-from terminé"
        );
    }

    resultat
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventaire::{Equipement, Inventaire, SourceIdentifiants};
    use nos_connect::erreurs::ErreurConnexion;
    use nos_connect::netconf_client::{Capacites, Filtre, OptionsEdition};
    use nos_connect::profil::ReglagesEffectifs;
    use nos_data::arbre::IdDatastore;
    use nos_data::defauts::ModeDefauts;
    use nos_data::fusion::{OperationParDefaut, Suppression};
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[test]
    fn filtre_sous_arbre_plusieurs_racines() {
        let id = IdEquipement::nouveau("r1").unwrap();
        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Explicite,
            filtres_lecture: vec![
                "<racine1 xmlns=\"urn:test:1\"/>".to_owned(),
                "<racine2 xmlns=\"urn:test:2\"/>".to_owned(),
            ],
        };

        let filtre = construire_filtre(&id, &reglages).unwrap();
        match filtre {
            Filtre::SousArbre(octets) => {
                assert_eq!(
                    octets,
                    b"<racine1 xmlns=\"urn:test:1\"/><racine2 xmlns=\"urn:test:2\"/>"
                );
            }
            _ => panic!("SousArbre attendu"),
        }

        let reglages_vide = ReglagesEffectifs {
            filtres_lecture: Vec::new(),
            ..reglages
        };
        assert!(construire_filtre(&id, &reglages_vide).is_err());
    }

    struct SessionMock {
        reponse_config: Result<Vec<u8>, ErreurConnexion>,
        reglages: Option<ReglagesEffectifs>,
        capacites: Capacites,
        fermeture_ok: bool,
    }

    impl SessionMock {
        fn nouveau(reponse_config: Result<Vec<u8>, ErreurConnexion>) -> Self {
            SessionMock {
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
            self.reponse_config.clone()
        }
        async fn lire_etat(&mut self, _f: Option<&Filtre>) -> Result<Vec<u8>, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn obtenir_schema(
            &mut self,
            _i: &str,
            _v: Option<&str>,
            _f: &str,
        ) -> Result<String, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn editer(
            &mut self,
            _c: IdDatastore,
            _cfg: &[u8],
            _o: &OptionsEdition,
        ) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn verrouiller(&mut self, _c: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn deverrouiller(&mut self, _c: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn valider(&mut self, _s: IdDatastore) -> Result<(), ErreurConnexion> {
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

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn aucun_commit_si_decodage_echoue() {
        let magasin = Magasin::en_memoire().unwrap();
        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "p1",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();
        Inventaire::sur(&magasin)
            .ajouter(eq.clone(), &["p1".to_owned()], "admin", Horodatage(1))
            .unwrap();
        assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(1)));

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compiler().unwrap());

        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Explicite,
            filtres_lecture: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session = SessionMock::nouveau(Ok(b"<conf><nom>invalide</conf>".to_vec()));
        let res = synchroniser_sur_session(
            &mut session,
            &eq,
            Some(&reglages),
            &schema,
            &magasin,
            "admin",
            Horodatage(2),
        )
        .await;

        assert!(res.is_err());
        assert_eq!(
            magasin.dernier_commit().unwrap(),
            Some(NumeroCommit(1)),
            "aucun commit n'a été ajouté au journal"
        );
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn synchroniser_sur_session_inchange_sans_version() {
        let magasin = Magasin::en_memoire().unwrap();
        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "p1",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        Inventaire::sur(&magasin)
            .ajouter(eq.clone(), &["p1".to_owned()], "admin", Horodatage(1))
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compiler().unwrap());

        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Explicite,
            filtres_lecture: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session =
            SessionMock::nouveau(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));

        // Première synchronisation : crée la version 1
        let r1 = synchroniser_sur_session(
            &mut session,
            &eq,
            Some(&reglages),
            &schema,
            &magasin,
            "admin",
            Horodatage(2),
        )
        .await
        .unwrap();
        assert_eq!(r1.version, Some(NumeroCommit(2)));
        assert!(!r1.inchange);
        assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(2)));

        // Seconde synchronisation : config identique, aucune nouvelle version
        let r2 = synchroniser_sur_session(
            &mut session,
            &eq,
            Some(&reglages),
            &schema,
            &magasin,
            "admin",
            Horodatage(3),
        )
        .await
        .unwrap();
        assert_eq!(r2.version, None);
        assert!(r2.inchange);
        assert_eq!(r2.changements.crees, 0);
        assert_eq!(r2.changements.modifies, 0);
        assert_eq!(r2.changements.supprimes, 0);
        assert_eq!(r2.changements.deplaces, 0);
        assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(2)));
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn lire_config_avec_mode_defauts_rapporter_tout_marque() {
        let id = IdEquipement::nouveau("r1").unwrap();
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; default "defaut"; } } }"#;
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compiler().unwrap());

        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::RapporterToutMarque,
            filtres_lecture: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session = SessionMock::nouveau(Ok(b"<conf xmlns=\"urn:m\" xmlns:wd=\"urn:ietf:params:xml:ns:netconf:default:1.0\"><nom wd:default=\"true\">defaut</nom></conf>".to_vec()));
        let arbre = lire_config_equipement(&id, &mut session, &reglages, &schema)
            .await
            .unwrap();
        // Avec forme_explicite, le noeud marqué wd:default="true" est retiré
        assert!(arbre.est_vide());
    }

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[tokio::test]
    async fn lire_config_reponse_espaces_blancs() {
        let id = IdEquipement::nouveau("r1").unwrap();
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compiler().unwrap());

        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Explicite,
            filtres_lecture: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session = SessionMock::nouveau(Ok(b"   \n  \t ".to_vec()));
        let arbre = lire_config_equipement(&id, &mut session, &reglages, &schema)
            .await
            .unwrap();
        assert!(arbre.est_vide());
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn synchroniser_sur_session_branches_reglages_et_inconnu() {
        let magasin = Magasin::en_memoire().unwrap();
        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "p1",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compiler().unwrap());

        let mut session = SessionMock::nouveau(Ok(Vec::new()));
        // 1. Equipement inconnu dans le magasin
        let err = synchroniser_sur_session(
            &mut session,
            &eq,
            None,
            &schema,
            &magasin,
            "admin",
            Horodatage(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ErreurEquipement::EquipementInconnu { .. }));

        // On ajoute l'équipement
        Inventaire::sur(&magasin)
            .ajouter(eq.clone(), &["p1".to_owned()], "admin", Horodatage(1))
            .unwrap();

        // 2. Aucun reglage nulle part
        let err = synchroniser_sur_session(
            &mut session,
            &eq,
            None,
            &schema,
            &magasin,
            "admin",
            Horodatage(2),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ErreurEquipement::ProfilIncompatible { .. }));

        // 3. Reglages de session et reglages d'argument qui different (tracing::warn!)
        let reglages1 = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Explicite,
            filtres_lecture: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };
        let mut reglages2 = reglages1.clone();
        reglages2.valider = true;

        let mut session_avec = SessionMock {
            reglages: Some(reglages1),
            ..SessionMock::nouveau(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()))
        };
        let rapport = synchroniser_sur_session(
            &mut session_avec,
            &eq,
            Some(&reglages2),
            &schema,
            &magasin,
            "admin",
            Horodatage(3),
        )
        .await
        .unwrap();
        assert!(rapport.version.is_some());
        assert!(!rapport.inchange);
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn synchroniser_depuis_equipement_inconnu() {
        let magasin = Magasin::en_memoire().unwrap();
        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "p1",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compiler().unwrap());

        let profil_yaml = "nom: p1\nmarque: test\nmodele: sim\nfamille: test\nniveau_support: simulateur\nreconnaissance:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  depart: [m]\ndatastore_cible: running\nfiltres_lecture:\n  - '<conf xmlns=\"urn:m\"/>'\n";
        let profil = ProfilEquipement::depuis_yaml(profil_yaml).unwrap();
        let connecteur = nos_connect::netconf_client::ConnecteurNetconf::pour_profil(profil);

        let err = synchroniser_depuis(
            &connecteur,
            &eq,
            None,
            &schema,
            &magasin,
            "admin",
            Horodatage(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ErreurEquipement::EquipementInconnu { .. }));
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn synchroniser_sur_session_succes_et_journal() {
        let magasin = Magasin::en_memoire().unwrap();
        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "p1",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        Inventaire::sur(&magasin)
            .ajouter(eq.clone(), &["p1".to_owned()], "admin", Horodatage(1))
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compiler().unwrap());

        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Explicite,
            filtres_lecture: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session = SessionMock {
            fermeture_ok: false,
            reglages: Some(reglages.clone()),
            ..SessionMock::nouveau(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()))
        };

        let rapport = synchroniser_sur_session(
            &mut session,
            &eq,
            Some(&reglages),
            &schema,
            &magasin,
            "admin",
            Horodatage(2),
        )
        .await
        .unwrap();

        // Le rapport et le commit dans le magasin sont valides
        assert_eq!(rapport.version, Some(NumeroCommit(2)));
        assert!(!rapport.inchange);
        assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(2)));
        let copie = magasin.lire_config(&eq.id, &schema).unwrap().unwrap();
        assert_eq!(copie.version, NumeroCommit(2));
        assert!(!copie.arbre.est_vide());
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn synchroniser_sur_session_capacites_seules_commit_fiche() {
        let magasin = Magasin::en_memoire().unwrap();
        let eq = Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "p1",
            SourceIdentifiants::Environnement {
                utilisateur: "U".to_owned(),
                mot_de_passe: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        Inventaire::sur(&magasin)
            .ajouter(eq.clone(), &["p1".to_owned()], "admin", Horodatage(1))
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compiler().unwrap());

        let reglages = ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Explicite,
            filtres_lecture: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session =
            SessionMock::nouveau(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));

        // Première synchronisation : crée la version 1
        let _ = synchroniser_sur_session(
            &mut session,
            &eq,
            Some(&reglages),
            &schema,
            &magasin,
            "admin",
            Horodatage(2),
        )
        .await
        .unwrap();
        assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(2)));

        // Session avec nouvelle capacité dans hello mais même configuration
        let mut session_caps =
            SessionMock::nouveau(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));
        session_caps.capacites = Capacites {
            base_1_0: true,
            candidate: true,
            toutes: vec![
                "urn:ietf:params:netconf:base:1.0".to_owned(),
                "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
            ],
            ..Capacites::default()
        };

        let r2 = synchroniser_sur_session(
            &mut session_caps,
            &eq,
            Some(&reglages),
            &schema,
            &magasin,
            "admin",
            Horodatage(3),
        )
        .await
        .unwrap();

        assert_eq!(r2.version, Some(NumeroCommit(3)));
        assert!(r2.inchange);
        // Un commit a été créé pour mettre à jour la fiche
        assert_eq!(magasin.dernier_commit().unwrap(), Some(NumeroCommit(3)));

        // On vérifie que la fiche enregistrée a les nouvelles capacités
        let fiche_mise_a_jour = Inventaire::sur(&magasin).obtenir(&eq.id).unwrap().unwrap();
        assert_eq!(fiche_mise_a_jour.capacites, session_caps.capacites.toutes);
    }
}
