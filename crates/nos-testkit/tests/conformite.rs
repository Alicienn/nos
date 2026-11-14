//! Tests d'acceptation verrouillés de WP515T : kit de conformité des profils et niveaux de support
//! (`nos_testkit::conformite`, contrat WP502).
//!
//! Les tests ne s'appuient que sur l'API publique du contrat. Le serveur (`PiloteServeur`) et
//! l'équipement (`SondeEquipement`) sont remplacés par de **faux** qui partagent un même « monde »
//! (configuration JSON RFC 7951, journal des `Set` reçus, mutisme) et qui savent injecter chaque
//! défaut visé (plan faux, écriture perdue, résidu, non-atomicité, écart non vu, serveur bloqué...).
//! Les profils et fragments sont **inventés** et écrits à l'exécution dans des dossiers temporaires.
//! Ils échouent tant que WP515 n'est pas codé (`unimplemented!`).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nos_testkit::conformite::{
    AccesEquipement, AttenduFragment, CapacitesObservees, CheminProfil, CibleVerification,
    ControleKit, EntreeRapport, EtatCertification, EtatProfilRegistre, EtatSynchro, FragmentKit,
    GenreAffiche, IdentiteProfil, MOTS_SECRETS, MesuresInformatives, ModuleObserve, NatureCible,
    NiveauPreuve, NiveauSupport, OperationAffichee, OperationsFragment, OptionsAudit,
    PiloteServeur, PlanAffiche, ProfilVu, RaisonNonApplicable, RapportConformite,
    ResultatApplication, ResultatCommitConfirme, ResultatControle, ResumeCible, SchemaObserve,
    SignatureHumaine, SondeEquipement, SourceRequetes, TransportCible, ValeurAChemin,
    ValeurAffichee, ValeurAttendue, Verdict, appliquer_signature_humaine, auditer,
    calculer_niveaux, canonique_xml, empreinte_profil, etat_profil_registre, executer_controle,
    masquer_secrets, mettre_a_jour_registre, plan_egal_requete, requete_egale_fragment,
};
use nos_testkit::sim_gnmi::{
    CheminControle, DecisionSimulee, DemandeSet, ElementControle, ErreurTestkit, FuturKit,
    MiseAJourControle, RequeteCaptureeGnmi, RpcGnmi, SecretGnmi, ValeurControle,
    VerificationTlsControle, encoder_demande_set,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Res = Result<(), Box<dyn Error>>;
type Reglage = fn(&mut Etat);
type Retouche = fn(&mut Value);

const HORODATAGE: &str = "2026-11-13T09:00:00Z";

// ---------------------------------------------------------------------------------------------
// Dossiers temporaires et fichiers
// ---------------------------------------------------------------------------------------------

static COMPTEUR: AtomicU64 = AtomicU64::new(0);

struct Dossier(PathBuf);

impl Dossier {
    fn nouveau() -> Result<Dossier, std::io::Error> {
        let n = COMPTEUR.fetch_add(1, Ordering::SeqCst);
        let chemin =
            std::env::temp_dir().join(format!("nos-conformite-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&chemin);
        std::fs::create_dir_all(&chemin)?;
        Ok(Dossier(chemin))
    }

    fn chemin(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ecrire(base: &Path, relatif: &str, contenu: &str) -> Result<(), std::io::Error> {
    let fichier = base.join(relatif);
    if let Some(parent) = fichier.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(fichier, contenu)
}

fn sha_hex(octets: &[u8]) -> String {
    Sha256::digest(octets)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn est_sha256(texte: &str) -> bool {
    texte.len() == 64
        && texte
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn lire_registre(chemin: &Path) -> Result<Value, Box<dyn Error>> {
    let texte = std::fs::read_to_string(chemin)?;
    Ok(yaml_serde::from_str::<Value>(&texte)?)
}

// ---------------------------------------------------------------------------------------------
// Profils et fragments inventés
// ---------------------------------------------------------------------------------------------

const PROFIL_GNMI: &str = "\
nom: banc-gnmi
marque: inventee
modele: simulee
famille: test
versions_logiciel: [\"1.0\"]
niveau_support: communautaire
transport:
  type: gnmi
  port: 9339
  encodage: json_ietf
  origine: openconfig
  chemins_lecture: [\"/interfaces\"]
  modeles_requis: [\"openconfig-interfaces\"]
  reconnaissance: [\"openconfig-interfaces\"]
modules:
  source: capacites-gnmi
  depart: [\"openconfig-interfaces\"]
strategie_ecriture:
  type: set-gnmi
kit_conformite:
  fragments: [\"fragments/interface.yaml\"]
";

const PROFIL_NETCONF: &str = "\
nom: banc-netconf
marque: inventee
modele: simulee
famille: test
niveau_support: communautaire
reconnaissance: [\"urn:ietf:params:netconf:capability:candidate:1.0\"]
transport: { type: netconf, port: 830 }
modules: { source: get-schema, depart: [\"modele-test\"] }
datastore_cible: candidate
mode_defauts: trim
filtres_lecture: ['<configuration xmlns=\"urn:exemple:test\"/>']
strategie_ecriture:
  type: candidate-commit
  commit_confirme: { delai_s: 120, persist: false }
";

const FRAGMENT_INTERFACE: &str = "\
format: 1
nom: interface-mtu
description: \"Règle le MTU d'une interface de test puis la supprime.\"
origine: openconfig
appliquer:
  suppressions:
    - \"/interfaces/interface[name=Ethernet7]\"
  mises_a_jour:
    - chemin: \"/interfaces/interface[name=Ethernet1]/config\"
      valeur: { name: Ethernet1, mtu: 9000 }
attendu:
  - chemin: \"/interfaces/interface[name=Ethernet1]/config/mtu\"
    valeur: 9000
  - chemin: \"/interfaces/interface[name=Ethernet9]\"
    absent: true
retour_a_vide:
  suppressions: [\"/interfaces/interface[name=Ethernet1]\"]
invalide:
  mises_a_jour:
    - chemin: \"/interfaces/interface[name=Ethernet1]/config/mtu\"
      valeur: \"pas-un-entier\"
";

const FRAGMENT_SANS_RETOUR_NI_INVALIDE: &str = "\
format: 1
nom: interface-mtu
origine: openconfig
appliquer:
  mises_a_jour:
    - chemin: \"/interfaces/interface[name=Ethernet1]/config\"
      valeur: { name: Ethernet1, mtu: 9000 }
attendu:
  - chemin: \"/interfaces/interface[name=Ethernet1]/config/mtu\"
    valeur: 9000
";

fn config_initiale() -> Value {
    json!({
        "interfaces": { "interface": [
            { "name": "Ethernet2", "config": { "name": "Ethernet2", "mtu": 1500 } },
            { "name": "Ethernet3", "config": { "name": "Ethernet3", "mtu": 1500 } }
        ] }
    })
}

// ---------------------------------------------------------------------------------------------
// Chemins et modèle JSON du faux équipement
// ---------------------------------------------------------------------------------------------

fn erreur_interne(raison: impl Into<String>) -> ErreurTestkit {
    ErreurTestkit::Interne {
        raison: raison.into(),
    }
}

fn element(segment: &str) -> Result<ElementControle, ErreurTestkit> {
    let (nom, mut reste) = match segment.find('[') {
        Some(i) => (&segment[..i], &segment[i..]),
        None => (segment, ""),
    };
    let mut cles = BTreeMap::new();
    while let Some(r) = reste.strip_prefix('[') {
        let fin = r
            .find(']')
            .ok_or_else(|| erreur_interne("crochet non fermé"))?;
        let (k, v) = r[..fin]
            .split_once('=')
            .ok_or_else(|| erreur_interne("clé sans valeur"))?;
        cles.insert(k.to_string(), v.to_string());
        reste = &r[fin + 1..];
    }
    Ok(ElementControle {
        nom: nom.to_string(),
        cles,
    })
}

/// Analyse `[origine:]/a/b[k=v]`. `origine` (s'il est donné) l'emporte sur celle du texte.
fn chemin(texte: &str, origine: Option<&str>) -> Result<CheminControle, ErreurTestkit> {
    let (origine_texte, corps) = match texte.find(':') {
        Some(i) if !texte.starts_with('/') => (Some(texte[..i].to_string()), &texte[i + 1..]),
        _ => (None, texte),
    };
    let mut elements = Vec::new();
    for segment in corps.split('/').filter(|s| !s.is_empty()) {
        elements.push(element(segment)?);
    }
    Ok(CheminControle {
        origine: origine.map(str::to_string).or(origine_texte),
        elements,
    })
}

fn cle_correspond(entree: &Value, cles: &BTreeMap<String, String>) -> bool {
    cles.iter().all(|(k, v)| match entree.get(k) {
        Some(Value::String(s)) => s == v,
        Some(autre) => autre.to_string().as_str() == v.as_str(),
        None => false,
    })
}

fn fusionner(cible: &mut Value, source: &Value) {
    match (cible.as_object_mut(), source.as_object()) {
        (Some(c), Some(s)) => {
            for (k, v) in s {
                match c.get_mut(k) {
                    Some(e) if e.is_object() && v.is_object() => fusionner(e, v),
                    _ => {
                        c.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        _ => *cible = source.clone(),
    }
}

fn mettre(noeud: &mut Value, elems: &[ElementControle], valeur: &Value, fusion: bool) {
    let Some((tete, reste)) = elems.split_first() else {
        if fusion {
            fusionner(noeud, valeur);
        } else {
            *noeud = valeur.clone();
        }
        return;
    };
    if !noeud.is_object() {
        *noeud = json!({});
    }
    let Some(obj) = noeud.as_object_mut() else {
        return;
    };
    if tete.cles.is_empty() {
        let enfant = obj.entry(tete.nom.clone()).or_insert(Value::Null);
        mettre(enfant, reste, valeur, fusion);
        return;
    }
    let liste = obj.entry(tete.nom.clone()).or_insert_with(|| json!([]));
    if !liste.is_array() {
        *liste = json!([]);
    }
    let Some(tab) = liste.as_array_mut() else {
        return;
    };
    let position = match tab.iter().position(|e| cle_correspond(e, &tete.cles)) {
        Some(i) => i,
        None => {
            let mut nouveau = serde_json::Map::new();
            for (k, v) in &tete.cles {
                nouveau.insert(k.clone(), Value::String(v.clone()));
            }
            tab.push(Value::Object(nouveau));
            tab.len() - 1
        }
    };
    if let Some(entree) = tab.get_mut(position) {
        mettre(entree, reste, valeur, fusion);
    }
}

fn supprimer(noeud: &mut Value, elems: &[ElementControle], residuel: bool) {
    let Some((tete, reste)) = elems.split_first() else {
        return;
    };
    let Some(obj) = noeud.as_object_mut() else {
        return;
    };
    if tete.cles.is_empty() {
        if reste.is_empty() {
            obj.remove(&tete.nom);
        } else if let Some(enfant) = obj.get_mut(&tete.nom) {
            supprimer(enfant, reste, residuel);
        }
        return;
    }
    let Some(tab) = obj.get_mut(&tete.nom).and_then(Value::as_array_mut) else {
        return;
    };
    if reste.is_empty() {
        if residuel {
            // Défaut injecté : ne retire que la sous-arborescence `config` (l'entrée reste).
            for e in tab.iter_mut().filter(|e| cle_correspond(e, &tete.cles)) {
                if let Some(o) = e.as_object_mut() {
                    o.remove("config");
                }
            }
        } else {
            tab.retain(|e| !cle_correspond(e, &tete.cles));
        }
    } else if let Some(entree) = tab.iter_mut().find(|e| cle_correspond(e, &tete.cles)) {
        supprimer(entree, reste, residuel);
    }
}

fn nettoyer(noeud: &mut Value) {
    match noeud {
        Value::Object(o) => {
            for (_, v) in o.iter_mut() {
                nettoyer(v);
            }
            o.retain(|_, v| !matches!(v, Value::Array(a) if a.is_empty()) && v != &json!({}));
        }
        Value::Array(a) => {
            for v in a.iter_mut() {
                nettoyer(v);
            }
        }
        _ => {}
    }
}

fn inverser_listes(noeud: &mut Value) {
    match noeud {
        Value::Array(a) => {
            a.reverse();
            for e in a.iter_mut() {
                inverser_listes(e);
            }
        }
        Value::Object(o) => {
            for (_, e) in o.iter_mut() {
                inverser_listes(e);
            }
        }
        _ => {}
    }
}

/// Règle de validation du faux équipement : la feuille `mtu` doit être un nombre.
fn valeur_invalide(c: &CheminControle, valeur: &Value) -> bool {
    let feuille_mtu = c.elements.last().is_some_and(|e| e.nom == "mtu");
    (feuille_mtu && !valeur.is_number())
        || valeur
            .as_object()
            .and_then(|o| o.get("mtu"))
            .is_some_and(|m| !m.is_number())
}

fn fausser(valeur: &Value, actif: bool) -> Value {
    if !actif {
        return valeur.clone();
    }
    match valeur {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| {
                    if k == "mtu" {
                        (k.clone(), json!(1500))
                    } else {
                        (k.clone(), fausser(v, true))
                    }
                })
                .collect(),
        ),
        autre => autre.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Le monde partagé : faux équipement, faux serveur
// ---------------------------------------------------------------------------------------------

/// Défauts injectables (tous faux par défaut : monde nominal).
#[derive(Clone, Default)]
struct Defauts {
    plan_valeur_fausse: bool,
    requete_aussi_fausse: bool,
    plan_ordre_inverse: bool,
    set_pendant_plan: bool,
    set_en_double: bool,
    journal_aveugle: bool,
    ecriture_perdue: bool,
    suppression_residuelle: bool,
    non_atomique: bool,
    accepte_invalide: bool,
    refus_ailleurs: bool,
    lecture_instable: bool,
    latence_lecture_ms: u64,
    synchro_aveugle: bool,
    toujours_hors_synchro: bool,
    serveur_bloque_si_muet: bool,
    serveur_indisponible_si_muet: bool,
    schema_en_erreur: bool,
    schema_incomplet: bool,
    capacites_en_erreur: bool,
    commit_non_annonce: bool,
    commit_non_defait: bool,
    trim_ignore: bool,
    lecture_en_erreur: bool,
    fuite: Option<String>,
}

struct Etat {
    config: Value,
    copie: Value,
    journal: Vec<RequeteCaptureeGnmi>,
    muet: bool,
    dernier_hors_bande: Option<String>,
    lectures: u32,
    capacites: CapacitesObservees,
    d: Defauts,
}

impl Etat {
    fn journaliser(&mut self, octets: Vec<u8>, decision: DecisionSimulee) {
        if self.d.journal_aveugle {
            return;
        }
        let numero = u64::try_from(self.journal.len()).unwrap_or(0) + 1;
        self.journal.push(RequeteCaptureeGnmi {
            numero,
            connexion: 1,
            rpc: RpcGnmi::Set,
            recue_a_ns: 0,
            octets,
            utilisateur: Some("testeur".to_string()),
            authentifiee: true,
            decision,
        });
    }

    fn appliquer_ops(
        &mut self,
        ops: &OperationsFragment,
        origine: Option<&str>,
        arret_invalide: bool,
    ) -> Result<(), ErreurTestkit> {
        let residuel = self.d.suppression_residuelle;
        for s in &ops.suppressions {
            let c = chemin(s, origine)?;
            supprimer(&mut self.config, &c.elements, residuel);
            nettoyer(&mut self.config);
        }
        for (liste, fusion) in [(&ops.remplacements, false), (&ops.mises_a_jour, true)] {
            for op in liste {
                let c = chemin(&op.chemin, origine)?;
                if arret_invalide && valeur_invalide(&c, &op.valeur) {
                    return Ok(());
                }
                mettre(&mut self.config, &c.elements, &op.valeur, fusion);
            }
        }
        Ok(())
    }

    fn premier_invalide(
        ops: &OperationsFragment,
        origine: Option<&str>,
    ) -> Result<Option<String>, ErreurTestkit> {
        for op in ops.remplacements.iter().chain(&ops.mises_a_jour) {
            let c = chemin(&op.chemin, origine)?;
            if valeur_invalide(&c, &op.valeur) {
                return Ok(Some(c.to_string()));
            }
        }
        Ok(None)
    }

    /// Un `Set` arrive à l'équipement. `Ok(Err(message))` : refusé par la cible.
    fn recevoir_set(
        &mut self,
        ops: &OperationsFragment,
        origine: Option<&str>,
    ) -> Result<Result<(), String>, ErreurTestkit> {
        let truque = self.d.plan_valeur_fausse && self.d.requete_aussi_fausse;
        let demande = demande_depuis(ops, origine, truque)?;
        let octets = encoder_demande_set(&demande)?;
        if let (Some(ch), false) = (
            Self::premier_invalide(ops, origine)?,
            self.d.accepte_invalide,
        ) {
            if self.d.non_atomique {
                self.appliquer_ops(ops, origine, true)?;
            }
            let code = if self.d.refus_ailleurs { 13 } else { 3 };
            self.journaliser(
                octets,
                DecisionSimulee::Statut {
                    code,
                    appliquee: false,
                },
            );
            let message = if self.d.refus_ailleurs {
                "erreur interne de la cible".to_string()
            } else {
                format!("INVALID_ARGUMENT : opération update {ch} refusée")
            };
            return Ok(Err(message));
        }
        if !self.d.ecriture_perdue {
            self.appliquer_ops(ops, origine, false)?;
        }
        self.journaliser(octets.clone(), DecisionSimulee::Traitee);
        if self.d.set_en_double {
            self.journaliser(octets, DecisionSimulee::Traitee);
        }
        Ok(Ok(()))
    }
}

fn demande_depuis(
    ops: &OperationsFragment,
    origine: Option<&str>,
    truque: bool,
) -> Result<DemandeSet, ErreurTestkit> {
    let mut demande = DemandeSet::default();
    for s in &ops.suppressions {
        demande.suppressions.push(chemin(s, origine)?);
    }
    for (liste, cible) in [
        (&ops.remplacements, &mut demande.remplacements),
        (&ops.mises_a_jour, &mut demande.mises_a_jour),
    ] {
        for op in liste {
            let octets = serde_json::to_vec(&fausser(&op.valeur, truque))
                .map_err(|e| erreur_interne(e.to_string()))?;
            cible.push(MiseAJourControle {
                chemin: chemin(&op.chemin, origine)?,
                valeur: ValeurControle::JsonIetf(octets),
            });
        }
    }
    Ok(demande)
}

fn plan_depuis(
    ops: &OperationsFragment,
    origine: Option<&str>,
    d: &Defauts,
) -> Result<PlanAffiche, ErreurTestkit> {
    let mut operations = Vec::new();
    for s in &ops.suppressions {
        operations.push(OperationAffichee {
            genre: GenreAffiche::Suppression,
            chemin: chemin(s, origine)?,
            valeur: None,
        });
    }
    for (liste, genre) in [
        (&ops.remplacements, GenreAffiche::Remplacement),
        (&ops.mises_a_jour, GenreAffiche::MiseAJour),
    ] {
        for op in liste {
            operations.push(OperationAffichee {
                genre,
                chemin: chemin(&op.chemin, origine)?,
                valeur: Some(ValeurAffichee::Json(fausser(
                    &op.valeur,
                    d.plan_valeur_fausse,
                ))),
            });
        }
    }
    if d.plan_ordre_inverse {
        operations.reverse();
    }
    Ok(PlanAffiche {
        operations,
        xml: None,
    })
}

struct Monde {
    etat: Mutex<Etat>,
}

impl Monde {
    fn nouveau(transport: TransportCible) -> Monde {
        let capacites = match transport {
            TransportCible::Gnmi => CapacitesObservees {
                capacites: vec![
                    "encodage:JSON".to_string(),
                    "encodage:JSON_IETF".to_string(),
                    "openconfig-interfaces:2.4.3".to_string(),
                ],
                modes_defauts: Vec::new(),
            },
            TransportCible::Netconf => CapacitesObservees {
                capacites: vec![
                    "urn:ietf:params:netconf:capability:candidate:1.0".to_string(),
                    "urn:ietf:params:netconf:capability:confirmed-commit:1.1".to_string(),
                    "urn:ietf:params:netconf:capability:with-defaults:1.0".to_string(),
                ],
                modes_defauts: vec!["report-all".to_string(), "trim".to_string()],
            },
        };
        Monde {
            etat: Mutex::new(Etat {
                config: config_initiale(),
                copie: config_initiale(),
                journal: Vec::new(),
                muet: false,
                dernier_hors_bande: None,
                lectures: 0,
                capacites,
                d: Defauts::default(),
            }),
        }
    }

    fn verrou(&self) -> MutexGuard<'_, Etat> {
        self.etat.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct FauxServeur {
    monde: Arc<Monde>,
}

impl FauxServeur {
    /// Si la cible est muette : un serveur nominal rend une erreur de délai vite ; un serveur
    /// défaillant se bloque.
    async fn garde_muet(&self) -> Result<(), ErreurTestkit> {
        let (muet, bloque) = {
            let e = self.monde.verrou();
            (e.muet, e.d.serveur_bloque_si_muet)
        };
        if !muet {
            return Ok(());
        }
        if bloque {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        Err(ErreurTestkit::DelaiDepasse {
            operation: "équipement muet".to_string(),
        })
    }
}

impl PiloteServeur for FauxServeur {
    fn synchroniser_depuis<'a>(&'a self, _equipement: &'a str) -> FuturKit<'a, ()> {
        Box::pin(async move {
            self.garde_muet().await?;
            let mut e = self.monde.verrou();
            e.copie = e.config.clone();
            Ok(())
        })
    }

    fn afficher_plan<'a>(
        &'a self,
        _equipement: &'a str,
        operations: &'a OperationsFragment,
        origine: Option<&'a str>,
    ) -> FuturKit<'a, PlanAffiche> {
        Box::pin(async move {
            self.garde_muet().await?;
            let mut e = self.monde.verrou();
            if e.d.set_pendant_plan {
                // Défaut : « afficher » écrit réellement.
                let _ = e.recevoir_set(operations, origine)?;
            }
            plan_depuis(operations, origine, &e.d)
        })
    }

    fn appliquer<'a>(
        &'a self,
        _equipement: &'a str,
        operations: &'a OperationsFragment,
        origine: Option<&'a str>,
    ) -> FuturKit<'a, ResultatApplication> {
        Box::pin(async move {
            self.garde_muet().await?;
            let mut e = self.monde.verrou();
            let plan = plan_depuis(operations, origine, &e.d)?;
            match e.recevoir_set(operations, origine)? {
                Ok(()) => {
                    if !e.d.ecriture_perdue {
                        e.copie = e.config.clone();
                    }
                    let message = match &e.d.fuite {
                        Some(f) => format!("accepté ({f})"),
                        None => "accepté".to_string(),
                    };
                    Ok(ResultatApplication {
                        plan,
                        succes: true,
                        message,
                    })
                }
                Err(message) => Ok(ResultatApplication {
                    plan,
                    succes: false,
                    message,
                }),
            }
        })
    }

    fn lire_config<'a>(&'a self, _equipement: &'a str) -> FuturKit<'a, Value> {
        Box::pin(async move {
            self.garde_muet().await?;
            Ok(self.monde.verrou().copie.clone())
        })
    }

    fn verifier_synchro<'a>(&'a self, _equipement: &'a str) -> FuturKit<'a, EtatSynchro> {
        Box::pin(async move {
            self.garde_muet().await?;
            let e = self.monde.verrou();
            if e.d.synchro_aveugle {
                return Ok(EtatSynchro::EnSynchro);
            }
            if e.d.toujours_hors_synchro {
                return Ok(EtatSynchro::HorsSynchro {
                    ecarts: vec!["/interfaces".to_string()],
                });
            }
            if e.config == e.copie {
                Ok(EtatSynchro::EnSynchro)
            } else {
                Ok(EtatSynchro::HorsSynchro {
                    ecarts: vec![
                        e.dernier_hors_bande
                            .clone()
                            .unwrap_or_else(|| "/".to_string()),
                    ],
                })
            }
        })
    }

    fn disponible<'a>(&'a self) -> FuturKit<'a, bool> {
        Box::pin(async move {
            let e = self.monde.verrou();
            Ok(!(e.muet && e.d.serveur_indisponible_si_muet))
        })
    }
}

struct FausseSonde {
    monde: Arc<Monde>,
    nature: NatureCible,
}

impl SondeEquipement for FausseSonde {
    fn nature(&self) -> NatureCible {
        self.nature
    }

    fn capacites<'a>(&'a self) -> FuturKit<'a, CapacitesObservees> {
        Box::pin(async move {
            let e = self.monde.verrou();
            if e.d.capacites_en_erreur {
                let raison = match &e.d.fuite {
                    Some(f) => format!("certificat refusé ({f})"),
                    None => "certificat refusé".to_string(),
                };
                return Err(ErreurTestkit::Tls { raison });
            }
            Ok(e.capacites.clone())
        })
    }

    fn lire<'a>(&'a self, _chemins: &'a [String]) -> FuturKit<'a, Value> {
        Box::pin(async move {
            let (latence, en_erreur, valeur) = {
                let mut e = self.monde.verrou();
                e.lectures += 1;
                let mut v = e.config.clone();
                if e.d.lecture_instable && e.lectures.is_multiple_of(2) {
                    inverser_listes(&mut v);
                }
                (e.d.latence_lecture_ms, e.d.lecture_en_erreur, v)
            };
            if latence > 0 {
                tokio::time::sleep(Duration::from_millis(latence)).await;
            }
            if en_erreur {
                return Err(ErreurTestkit::Transport {
                    raison: "lecture impossible".to_string(),
                });
            }
            Ok(valeur)
        })
    }

    fn lire_schema<'a>(&'a self) -> FuturKit<'a, SchemaObserve> {
        Box::pin(async move {
            let e = self.monde.verrou();
            if e.d.schema_en_erreur {
                let raison = match &e.d.fuite {
                    Some(f) => format!("source injoignable (authentification {f})"),
                    None => "source injoignable".to_string(),
                };
                return Err(ErreurTestkit::Transport { raison });
            }
            if e.d.schema_incomplet {
                return Ok(SchemaObserve {
                    modules: vec![ModuleObserve {
                        nom: "autre-module".to_string(),
                        revision: None,
                    }],
                });
            }
            Ok(SchemaObserve {
                modules: vec![
                    ModuleObserve {
                        nom: "modele-test".to_string(),
                        revision: None,
                    },
                    ModuleObserve {
                        nom: "openconfig-interfaces".to_string(),
                        revision: Some("2.4.3".to_string()),
                    },
                ],
            })
        })
    }

    fn lire_avec_defauts<'a>(&'a self, mode: &'a str) -> FuturKit<'a, Value> {
        Box::pin(async move {
            let complet = json!({ "interfaces": { "interface": [
                { "name": "Ethernet2", "config": { "name": "Ethernet2", "mtu": 1500, "enabled": true } }
            ] } });
            let reduit = json!({ "interfaces": { "interface": [
                { "name": "Ethernet2", "config": { "name": "Ethernet2", "mtu": 1500 } }
            ] } });
            let ignore = self.monde.verrou().d.trim_ignore;
            if mode == "trim" && !ignore {
                Ok(reduit)
            } else {
                Ok(complet)
            }
        })
    }

    fn commit_confirme<'a>(&'a self, _delai_s: u32) -> FuturKit<'a, ResultatCommitConfirme> {
        Box::pin(async move {
            let e = self.monde.verrou();
            Ok(ResultatCommitConfirme {
                annonce: !e.d.commit_non_annonce,
                defait_seul: !e.d.commit_non_annonce && !e.d.commit_non_defait,
            })
        })
    }

    fn requetes_recues<'a>(&'a self) -> FuturKit<'a, Option<SourceRequetes>> {
        Box::pin(async move {
            if self.nature == NatureCible::SimulateurTestkit {
                Ok(Some(SourceRequetes::Gnmi(
                    self.monde.verrou().journal.clone(),
                )))
            } else {
                Ok(None)
            }
        })
    }

    fn modifier_hors_bande<'a>(
        &'a self,
        chemin_texte: &'a str,
        valeur: &'a Value,
    ) -> FuturKit<'a, ()> {
        Box::pin(async move {
            let c = chemin(chemin_texte, None)?;
            let mut e = self.monde.verrou();
            mettre(&mut e.config, &c.elements, valeur, false);
            e.dernier_hors_bande = Some(chemin_texte.to_string());
            Ok(())
        })
    }

    fn rendre_muet<'a>(&'a self, muet: bool) -> FuturKit<'a, ()> {
        Box::pin(async move {
            self.monde.verrou().muet = muet;
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Le banc : profil sur disque + faux + options
// ---------------------------------------------------------------------------------------------

struct Banc {
    dossier: Dossier,
    profil: CheminProfil,
    vu: ProfilVu,
    cible: CibleVerification,
    monde: Arc<Monde>,
    sonde: FausseSonde,
    serveur: FauxServeur,
    options: OptionsAudit,
}

fn acces(transport: TransportCible) -> AccesEquipement {
    let mut a = AccesEquipement::nouveau("equipement-test", transport, "127.0.0.1:9339");
    a.utilisateur = Some("testeur".to_string());
    a.variable_mot_de_passe = Some("NOS_VARIABLE_MOT_DE_PASSE_TEST".to_string());
    a.verification_tls = Some(VerificationTlsControle::Empreinte("ab".repeat(32)));
    a.empreinte_cle_hote = Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
    a
}

fn cible_de(nature: NatureCible, transport: TransportCible) -> CibleVerification {
    match nature {
        NatureCible::SimulateurTestkit => CibleVerification::SimulateurTestkit(acces(transport)),
        NatureCible::ImageConstructeur => CibleVerification::ImageConstructeur {
            image: "banc:1.0".to_string(),
            acces: acces(transport),
        },
        NatureCible::MaterielReel => CibleVerification::MaterielReel {
            reference: "inv-0001".to_string(),
            acces: acces(transport),
        },
    }
}

fn options_de_test() -> OptionsAudit {
    OptionsAudit {
        horodatage: Some(HORODATAGE.to_string()),
        delai_controle: Duration::from_secs(8),
        delai_muet: Duration::from_millis(400),
        ..OptionsAudit::par_defaut()
    }
}

impl Banc {
    fn gnmi(nature: NatureCible) -> Result<Banc, Box<dyn Error>> {
        Banc::nouveau(TransportCible::Gnmi, nature, "banc-gnmi", PROFIL_GNMI, true)
    }

    fn netconf(nature: NatureCible, profil_yaml: &str) -> Result<Banc, Box<dyn Error>> {
        Banc::nouveau(
            TransportCible::Netconf,
            nature,
            "banc-netconf",
            profil_yaml,
            false,
        )
    }

    fn nouveau(
        transport: TransportCible,
        nature: NatureCible,
        nom: &str,
        profil_yaml: &str,
        avec_fragment: bool,
    ) -> Result<Banc, Box<dyn Error>> {
        let dossier = Dossier::nouveau()?;
        let racine = dossier.chemin().join("profils").join(nom);
        ecrire(&racine, "profil.yaml", profil_yaml)?;
        if avec_fragment {
            ecrire(&racine, "fragments/interface.yaml", FRAGMENT_INTERFACE)?;
        }
        let profil = CheminProfil::nouveau(&racine);
        let vu = ProfilVu::lire(&profil)?;
        let monde = Arc::new(Monde::nouveau(transport));
        Ok(Banc {
            dossier,
            profil,
            vu,
            cible: cible_de(nature, transport),
            sonde: FausseSonde {
                monde: Arc::clone(&monde),
                nature,
            },
            serveur: FauxServeur {
                monde: Arc::clone(&monde),
            },
            monde,
            options: options_de_test(),
        })
    }

    fn regler(&self, f: impl FnOnce(&mut Etat)) {
        f(&mut self.monde.verrou());
    }

    fn racine(&self) -> &Path {
        self.profil.dossier()
    }

    fn registre(&self) -> PathBuf {
        self.dossier.chemin().join("profils").join("registre.yaml")
    }

    async fn controle(&self, c: ControleKit) -> Result<ResultatControle, ErreurTestkit> {
        executer_controle(
            c,
            &self.profil,
            &self.vu,
            &self.cible,
            &self.sonde,
            &self.serveur,
            &self.options,
        )
        .await
    }

    async fn audit(&self) -> Result<RapportConformite, ErreurTestkit> {
        self.audit_sur(&self.profil).await
    }

    async fn audit_sur(&self, profil: &CheminProfil) -> Result<RapportConformite, ErreurTestkit> {
        auditer(
            profil,
            &self.cible,
            &self.sonde,
            &self.serveur,
            &self.options,
        )
        .await
    }

    fn nb_set(&self) -> usize {
        self.monde.verrou().journal.len()
    }
}

// ---------------------------------------------------------------------------------------------
// Rapports de synthèse (sans passer par un audit)
// ---------------------------------------------------------------------------------------------

fn resultat(c: ControleKit, verdict: Verdict) -> ResultatControle {
    let non_applicable = verdict == Verdict::NonApplicable;
    ResultatControle {
        controle: c,
        verdict,
        raison_non_applicable: non_applicable.then_some(RaisonNonApplicable::FonctionNonDeclaree),
        niveau_preuve: (c == ControleKit::Kit06 && verdict == Verdict::Reussi)
            .then_some(NiveauPreuve::OctetsRecus),
        duree_ms: 5,
        diagnostic: "contrôle simulé".to_string(),
        preuves: Vec::new(),
    }
}

fn tous_reussis() -> Vec<ResultatControle> {
    ControleKit::tous()
        .into_iter()
        .map(|c| resultat(c, Verdict::Reussi))
        .collect()
}

fn avec_verdict(
    mut liste: Vec<ResultatControle>,
    c: ControleKit,
    verdict: Verdict,
) -> Vec<ResultatControle> {
    liste.retain(|r| r.controle != c);
    liste.push(resultat(c, verdict));
    liste.sort_by_key(|r| r.controle);
    liste
}

fn entree(
    nom: &str,
    empreinte: &str,
    nature: NatureCible,
    controles: Vec<ResultatControle>,
    partiel: bool,
) -> EntreeRapport {
    EntreeRapport {
        horodatage: HORODATAGE.to_string(),
        profil: IdentiteProfil {
            nom: nom.to_string(),
            chemin: format!("profils/{nom}"),
            empreinte_sha256: empreinte.to_string(),
        },
        cible: ResumeCible {
            nature,
            transport: TransportCible::Gnmi,
            adresse: "127.0.0.1:9339".to_string(),
            reference: match nature {
                NatureCible::SimulateurTestkit => None,
                NatureCible::ImageConstructeur => Some("banc:1.0".to_string()),
                NatureCible::MaterielReel => Some("inv-0001".to_string()),
            },
        },
        controles,
        niveau_declare: Some(NiveauSupport::Simulateur),
        mesures: MesuresInformatives::default(),
        partiel,
    }
}

fn rapport_synth(
    nom: &str,
    empreinte: &str,
    nature: NatureCible,
    controles: Vec<ResultatControle>,
    partiel: bool,
) -> Result<RapportConformite, ErreurTestkit> {
    RapportConformite::construire(entree(nom, empreinte, nature, controles, partiel))
}

fn entree_registre(nom: &str, niveau: &str, empreinte: &str, signature: bool) -> String {
    let mut texte = format!(
        "  {nom}:\n    niveau: {niveau}\n    empreinte_profil: \"{empreinte}\"\n    version_kit: \"0.0.0\"\n    date: \"2026-01-01T00:00:00Z\"\n    cible: image-constructeur\n    rapport_sha256: \"{}\"\n    controles: {{ reussis: 12, echoues: 0, non_applicables: 2 }}\n    a_revalider: false\n",
        "b".repeat(64)
    );
    if signature {
        texte.push_str(&format!(
            "    signature_humaine:\n      signataire: \"Camille Test\"\n      date: \"2026-02-01T10:00:00Z\"\n      empreinte_profil: \"{empreinte}\"\n      empreinte_rapport: \"{}\"\n",
            "c".repeat(64)
        ));
    }
    texte
}

fn registre_yaml(entrees: &[String]) -> String {
    format!("version_format: 1\nprofils:\n{}", entrees.concat())
}

// =============================================================================================
// Fragments (format et confinement)
// =============================================================================================

// exigence: BRIEF-PROD-4
// exigence: BRIEF-SEC-1
#[test]
fn k00_fragments_format_et_confinement() -> Res {
    let f = FragmentKit::depuis_yaml(FRAGMENT_INTERFACE, "interface.yaml")?;
    assert_eq!(f.nom, "interface-mtu");
    assert_eq!(f.origine.as_deref(), Some("openconfig"));
    assert_eq!(
        f.appliquer.suppressions,
        vec!["/interfaces/interface[name=Ethernet7]".to_string()]
    );
    assert_eq!(f.appliquer.mises_a_jour.len(), 1);
    assert_eq!(
        f.appliquer.mises_a_jour.first().map(|v| v.valeur.clone()),
        Some(json!({ "name": "Ethernet1", "mtu": 9000 }))
    );
    assert_eq!(f.attendu.len(), 2);
    assert_eq!(
        f.attendu.first(),
        Some(&AttenduFragment {
            chemin: "/interfaces/interface[name=Ethernet1]/config/mtu".to_string(),
            valeur: ValeurAttendue::Presente(json!(9000)),
        })
    );
    assert_eq!(
        f.attendu.get(1).map(|a| a.valeur.clone()),
        Some(ValeurAttendue::Absente)
    );
    assert!(f.retour_a_vide.is_some());
    assert!(f.invalide.is_some());

    // Champ inconnu, `valeur` et `absent` ensemble, noms de secret : refusés.
    let inconnu = format!("{FRAGMENT_INTERFACE}champ_inconnu: 1\n");
    assert!(FragmentKit::depuis_yaml(&inconnu, "a.yaml").is_err());
    let deux = FRAGMENT_INTERFACE.replace("    absent: true", "    valeur: 1\n    absent: true");
    assert!(FragmentKit::depuis_yaml(&deux, "a.yaml").is_err());
    for mot in ["mot_de_passe", "secret", "cle_privee", "jeton"] {
        let avec_secret = format!("{FRAGMENT_INTERFACE}{mot}: valeur-de-test-123\n");
        assert!(
            FragmentKit::depuis_yaml(&avec_secret, "a.yaml").is_err(),
            "{mot}"
        );
    }

    // Plus de 1 000 opérations : refusé.
    let mut gros = String::from("format: 1\nnom: gros\nappliquer:\n  mises_a_jour:\n");
    for i in 0..1001 {
        gros.push_str(&format!(
            "    - chemin: \"/interfaces/interface[name=E{i}]/config\"\n      valeur: {{ name: E{i} }}\n"
        ));
    }
    gros.push_str("attendu: []\n");
    assert!(FragmentKit::depuis_yaml(&gros, "gros.yaml").is_err());

    // Confinement : `..`, fichier absent, dossier au lieu d'un fichier.
    let dossier = Dossier::nouveau()?;
    let racine = dossier.chemin().join("profils").join("p");
    ecrire(&racine, "fragments/ok.yaml", FRAGMENT_INTERFACE)?;
    ecrire(dossier.chemin(), "hors.yaml", FRAGMENT_INTERFACE)?;
    let profil = CheminProfil::nouveau(&racine);
    let charge = FragmentKit::charger(&profil, "fragments/ok.yaml")?;
    assert_eq!(charge.nom, "interface-mtu");
    assert!(matches!(
        FragmentKit::charger(&profil, "../../hors.yaml"),
        Err(ErreurTestkit::Fragment { .. })
    ));
    assert!(matches!(
        FragmentKit::charger(&profil, "fragments/absent.yaml"),
        Err(ErreurTestkit::Fragment { .. })
    ));
    assert!(FragmentKit::charger(&profil, "fragments").is_err());
    Ok(())
}

// =============================================================================================
// Contrôles KIT-01 à KIT-14
// =============================================================================================

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k01_controle_format_invalide() -> Res {
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    // Nominal : la lecture indépendante voit ce que le profil déclare.
    assert_eq!(banc.vu.nom, "banc-gnmi");
    assert_eq!(banc.vu.transports.len(), 1);
    assert_eq!(
        banc.vu
            .transports
            .first()
            .map(|t| t.type_transport.as_str()),
        Some("gnmi")
    );
    assert_eq!(
        banc.vu.fragments,
        vec!["fragments/interface.yaml".to_string()]
    );
    assert_eq!(banc.vu.strategie_ecriture.as_deref(), Some("set-gnmi"));
    let rapport = banc.audit().await?;
    assert_eq!(
        rapport.controles().first().map(|c| c.verdict),
        Some(Verdict::Reussi)
    );

    let variantes: Vec<(&str, String)> = vec![
        (
            "champ obligatoire manquant",
            PROFIL_GNMI.replace("nom: banc-gnmi\n", ""),
        ),
        ("champ inconnu", format!("{PROFIL_GNMI}champ_inconnu: 1\n")),
        (
            "niveau invalide",
            PROFIL_GNMI.replace("communautaire", "platine"),
        ),
        (
            "transport et transports",
            format!(
                "{PROFIL_GNMI}transports: [{{ type: gnmi, port: 1, chemins_lecture: [\"/a\"] }}]\n"
            ),
        ),
        (
            "stratégie incohérente",
            PROFIL_GNMI.replace("type: set-gnmi", "type: candidate-commit"),
        ),
        (
            "sans chemins de lecture",
            PROFIL_GNMI.replace("chemins_lecture: [\"/interfaces\"]", "chemins_lecture: []"),
        ),
        (
            "fragment déclaré absent",
            PROFIL_GNMI.replace("fragments/interface.yaml", "fragments/absent.yaml"),
        ),
        (
            "fragment qui sort du dossier",
            PROFIL_GNMI.replace("fragments/interface.yaml", "../x.yaml"),
        ),
        ("yaml illisible", "nom: [pas fermé\n".to_string()),
    ];
    for (nom, texte) in &variantes {
        let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
        ecrire(banc.racine(), "profil.yaml", texte)?;
        let r = banc.audit().await?;
        let premier = r.controles().first().map(|c| (c.controle, c.verdict));
        assert_eq!(
            premier,
            Some((ControleKit::Kit01, Verdict::Echoue)),
            "{nom}"
        );
        // L'échec de KIT-01 arrête tout : les autres contrôles sont absents.
        assert_eq!(r.controles().len(), 1, "{nom}");
        assert_eq!(r.code_sortie(), 1, "{nom}");
        assert_eq!(r.niveau_atteint(), NiveauSupport::Communautaire, "{nom}");
    }

    // La lecture seule refuse aussi les trois fautes de structure les plus nettes.
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    for texte in [&variantes[0].1, &variantes[1].1, &variantes[2].1] {
        ecrire(banc.racine(), "profil.yaml", texte)?;
        assert!(matches!(
            ProfilVu::lire(&banc.profil),
            Err(ErreurTestkit::Profil { .. })
        ));
    }
    // Fichier de profil trop gros (plus de 1 Mio).
    let gros = format!("{PROFIL_GNMI}# {}\n", "x".repeat(1024 * 1024 + 16));
    ecrire(banc.racine(), "profil.yaml", &gros)?;
    assert!(ProfilVu::lire(&banc.profil).is_err());
    // Dossier de profil introuvable : erreur du kit, pas un rapport.
    let absent = CheminProfil::nouveau(&banc.dossier.chemin().join("profils").join("inexistant"));
    assert!(banc.audit_sur(&absent).await.is_err());
    Ok(())
}

// exigence: BRIEF-PROD-4
// exigence: BRIEF-SEC-1
#[tokio::test]
async fn k02_controle_proprete_secret_present() -> Res {
    let secret = "Zx9-valeur-connue";
    let sales: Vec<(&str, &str, String)> = vec![
        (
            "yang constructeur",
            "ancien.yang",
            "module x { namespace urn:x; prefix x; }\n".to_string(),
        ),
        (
            "clé privée PEM",
            "cles/cle.pem",
            // En-tête coupé en deux : le vérificateur juridique refuse l'en-tête entier dans le dépôt.
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----\nAAAA\n-----END ",
                "PRIVATE KEY-----\n"
            )
            .to_string(),
        ),
        (
            "clé privée OpenSSH",
            "cles/id",
            concat!(
                "-----BEGIN OPENSSH ",
                "PRIVATE KEY-----\nAAAA\n-----END OPENSSH ",
                "PRIVATE KEY-----\n"
            )
            .to_string(),
        ),
        (
            "champ mot_de_passe",
            "notes.yaml",
            "mot_de_passe: valeur-de-test-123\n".to_string(),
        ),
        (
            "champ jeton",
            "notes.yaml",
            "jeton: valeur-de-test-123\n".to_string(),
        ),
        (
            "secret connu",
            "LISEZMOI.md",
            format!("connexion avec {secret} sur le banc\n"),
        ),
    ];
    let propre = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let r = propre.controle(ControleKit::Kit02).await?;
    assert_eq!(r.verdict, Verdict::Reussi);

    for (nom, fichier, contenu) in &sales {
        let mut banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
        banc.options.secrets_connus = vec![SecretGnmi::nouveau(secret)];
        ecrire(banc.racine(), fichier, contenu)?;
        let r = banc.controle(ControleKit::Kit02).await?;
        assert_eq!(r.verdict, Verdict::Echoue, "{nom}");
        // Le diagnostic ne recopie ni le secret, ni la valeur du champ.
        let texte = format!("{} {:?}", r.diagnostic, r);
        assert!(!texte.contains(secret), "{nom}");
        assert!(!texte.contains("valeur-de-test-123"), "{nom}");
    }
    // Chaque mot de la liste unique est refusé comme nom de champ (même liste que le masquage).
    for mot in MOTS_SECRETS {
        let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
        ecrire(
            banc.racine(),
            "parametres.yaml",
            &format!("{mot}: valeur-de-test-123\n"),
        )?;
        let r = banc.controle(ControleKit::Kit02).await?;
        assert_eq!(r.verdict, Verdict::Echoue, "{mot}");
    }
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k03_controle_capacites_incoherentes() -> Res {
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let r = banc.controle(ControleKit::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Reussi);

    // Modèle requis absent de ce que la cible annonce.
    banc.regler(|e| {
        e.capacites
            .capacites
            .retain(|c| !c.starts_with("openconfig-interfaces"));
    });
    let r = banc.controle(ControleKit::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Echoue);
    // Encodage `JSON_IETF` absent.
    banc.regler(|e| {
        e.capacites.capacites = vec![
            "openconfig-interfaces:2.4.3".to_string(),
            "encodage:JSON".to_string(),
        ];
    });
    let r = banc.controle(ControleKit::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Echoue);
    // Certificat refusé : échec du contrôle, pas une erreur du kit.
    banc.regler(|e| e.d.capacites_en_erreur = true);
    let r = banc.controle(ControleKit::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Echoue);

    // NETCONF : la `reconnaissance` du profil doit figurer dans les capacités annoncées.
    let nc = Banc::netconf(NatureCible::ImageConstructeur, PROFIL_NETCONF)?;
    let r = nc.controle(ControleKit::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Reussi);
    nc.regler(|e| e.capacites.capacites.retain(|c| !c.contains("candidate")));
    let r = nc.controle(ControleKit::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Echoue);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k04_controle_source_modeles_introuvable() -> Res {
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let r = banc.controle(ControleKit::Kit04).await?;
    assert_eq!(r.verdict, Verdict::Reussi);

    banc.regler(|e| e.d.schema_en_erreur = true);
    let r = banc.controle(ControleKit::Kit04).await?;
    assert_eq!(r.verdict, Verdict::Echoue);
    assert!(!r.diagnostic.is_empty());

    banc.regler(|e| {
        e.d.schema_en_erreur = false;
        e.d.schema_incomplet = true;
    });
    let r = banc.controle(ControleKit::Kit04).await?;
    assert_eq!(r.verdict, Verdict::Echoue);

    // `get-schema` : le module de `depart` doit être rendu.
    let nc = Banc::netconf(NatureCible::ImageConstructeur, PROFIL_NETCONF)?;
    assert_eq!(
        nc.controle(ControleKit::Kit04).await?.verdict,
        Verdict::Reussi
    );
    nc.regler(|e| e.d.schema_incomplet = true);
    assert_eq!(
        nc.controle(ControleKit::Kit04).await?.verdict,
        Verdict::Echoue
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k05_controle_lecture_non_idempotente() -> Res {
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let r = banc.controle(ControleKit::Kit05).await?;
    assert_eq!(r.verdict, Verdict::Reussi);

    // Deux lectures dont l'ordre des entrées de liste change : échec (strict par défaut).
    banc.regler(|e| e.d.lecture_instable = true);
    let r = banc.controle(ControleKit::Kit05).await?;
    assert_eq!(r.verdict, Verdict::Echoue);
    assert!(!r.diagnostic.is_empty());

    // Deux lectures vides ne prouvent rien : échec aussi.
    banc.regler(|e| {
        e.d.lecture_instable = false;
        e.config = json!({});
        e.copie = json!({});
    });
    let r = banc.controle(ControleKit::Kit05).await?;
    assert_eq!(r.verdict, Verdict::Echoue);

    // Une lecture qui échoue : échec du contrôle.
    banc.regler(|e| {
        e.config = config_initiale();
        e.d.lecture_en_erreur = true;
    });
    let r = banc.controle(ControleKit::Kit05).await?;
    assert_eq!(r.verdict, Verdict::Echoue);
    Ok(())
}

fn defaut_plan_faux(e: &mut Etat) {
    e.d.plan_valeur_fausse = true;
}

fn defaut_plan_et_requete_faux(e: &mut Etat) {
    e.d.plan_valeur_fausse = true;
    e.d.requete_aussi_fausse = true;
}

fn defaut_plan_ordre(e: &mut Etat) {
    e.d.plan_ordre_inverse = true;
}

fn defaut_afficher_ecrit(e: &mut Etat) {
    e.d.set_pendant_plan = true;
}

fn defaut_deux_set(e: &mut Etat) {
    e.d.set_en_double = true;
}

fn defaut_journal_vide(e: &mut Etat) {
    e.d.journal_aveugle = true;
}

fn defaut_ecriture_perdue(e: &mut Etat) {
    e.d.ecriture_perdue = true;
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn k06_controle_plan_different_requete() -> Res {
    // Nominal sur le simulateur : preuve par les octets reçus.
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let r = banc.controle(ControleKit::Kit06).await?;
    assert_eq!(r.verdict, Verdict::Reussi, "{}", r.diagnostic);
    assert_eq!(r.niveau_preuve, Some(NiveauPreuve::OctetsRecus));
    assert!(!r.preuves.is_empty());
    assert!(
        banc.nb_set() >= 1,
        "au moins un Set reçu pour l'application"
    );

    // Nominal sur une image : la preuve est celle de l'effet, écrite comme telle.
    let image = Banc::gnmi(NatureCible::ImageConstructeur)?;
    let r = image.controle(ControleKit::Kit06).await?;
    assert_eq!(r.verdict, Verdict::Reussi, "{}", r.diagnostic);
    assert_eq!(r.niveau_preuve, Some(NiveauPreuve::EffetRelu));

    // Défauts, sur le simulateur.
    let defauts: Vec<(&str, Reglage)> = vec![
        ("plan affiché différent de la requête", defaut_plan_faux),
        (
            "plan et requête faux de la même façon",
            defaut_plan_et_requete_faux,
        ),
        ("plan dans un autre ordre", defaut_plan_ordre),
        ("afficher écrit", defaut_afficher_ecrit),
        ("deux Set pour une application", defaut_deux_set),
        ("journal vide", defaut_journal_vide),
        ("écriture perdue", defaut_ecriture_perdue),
    ];
    for (nom, regler) in defauts {
        let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
        banc.regler(regler);
        let r = banc.controle(ControleKit::Kit06).await?;
        assert_eq!(r.verdict, Verdict::Echoue, "{nom}");
        // Le diagnostic ne contient jamais une valeur de configuration.
        assert!(!r.diagnostic.contains("9000"), "{nom} : {}", r.diagnostic);
        assert!(!r.diagnostic.contains("1500"), "{nom} : {}", r.diagnostic);
    }
    // L'écart de valeur nomme le chemin fautif.
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    banc.regler(defaut_plan_faux);
    let r = banc.controle(ControleKit::Kit06).await?;
    assert!(r.diagnostic.contains("Ethernet1"), "{}", r.diagnostic);

    // Image : une écriture perdue est vue par la relecture de l'effet.
    let image = Banc::gnmi(NatureCible::ImageConstructeur)?;
    image.regler(defaut_ecriture_perdue);
    let r = image.controle(ControleKit::Kit06).await?;
    assert_eq!(r.verdict, Verdict::Echoue);

    // Sans fragment : donnée absente du profil.
    let sans = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let mut vu = sans.vu.clone();
    vu.fragments.clear();
    let r = executer_controle(
        ControleKit::Kit06,
        &sans.profil,
        &vu,
        &sans.cible,
        &sans.sonde,
        &sans.serveur,
        &sans.options,
    )
    .await?;
    assert_eq!(r.verdict, Verdict::NonApplicable);
    assert_eq!(
        r.raison_non_applicable,
        Some(RaisonNonApplicable::DonneeProfilAbsente)
    );
    Ok(())
}

fn fragment_ops() -> OperationsFragment {
    OperationsFragment {
        suppressions: vec!["/interfaces/interface[name=Ethernet7]".to_string()],
        remplacements: Vec::new(),
        mises_a_jour: vec![ValeurAChemin {
            chemin: "/interfaces/interface[name=Ethernet1]/config".to_string(),
            valeur: json!({ "name": "Ethernet1", "mtu": 9000 }),
        }],
    }
}

fn demande_nominale(origine: Option<&str>, valeur: &Value) -> Result<DemandeSet, ErreurTestkit> {
    Ok(DemandeSet {
        prefixe: None,
        suppressions: vec![chemin("/interfaces/interface[name=Ethernet7]", origine)?],
        remplacements: Vec::new(),
        mises_a_jour: vec![MiseAJourControle {
            chemin: chemin("/interfaces/interface[name=Ethernet1]/config", origine)?,
            valeur: ValeurControle::JsonIetf(
                serde_json::to_vec(valeur).map_err(|e| erreur_interne(e.to_string()))?,
            ),
        }],
    })
}

fn plan_nominal(
    origine: Option<&str>,
    valeur: ValeurAffichee,
) -> Result<PlanAffiche, ErreurTestkit> {
    Ok(PlanAffiche {
        operations: vec![
            OperationAffichee {
                genre: GenreAffiche::Suppression,
                chemin: chemin("/interfaces/interface[name=Ethernet7]", origine)?,
                valeur: None,
            },
            OperationAffichee {
                genre: GenreAffiche::MiseAJour,
                chemin: chemin("/interfaces/interface[name=Ethernet1]/config", origine)?,
                valeur: Some(valeur),
            },
        ],
        xml: None,
    })
}

fn demande_tableau(valeur: &Value) -> Result<DemandeSet, ErreurTestkit> {
    Ok(DemandeSet {
        prefixe: None,
        suppressions: Vec::new(),
        remplacements: Vec::new(),
        mises_a_jour: vec![MiseAJourControle {
            chemin: chemin("/a/b", None)?,
            valeur: ValeurControle::JsonIetf(
                serde_json::to_vec(valeur).map_err(|e| erreur_interne(e.to_string()))?,
            ),
        }],
    })
}

// exigence: BRIEF-SIG-1
#[test]
fn k06b_comparaison_plan_requete_et_fragment() -> Res {
    let op = Some("openconfig");
    let valeur = json!({ "name": "Ethernet1", "mtu": 9000 });
    let permute = json!({ "mtu": 9000, "name": "Ethernet1" });
    let fragment = fragment_ops();
    let plan = plan_nominal(op, ValeurAffichee::Json(valeur.clone()))?;

    // Nominal : l'ordre des clés d'un objet ne compte pas.
    let recu = demande_nominale(op, &permute)?;
    assert_eq!(plan_egal_requete(&plan, &recu, &fragment, op), Ok(()));
    assert_eq!(requete_egale_fragment(&recu, &fragment, op), Ok(()));

    // Valeur différente : écart, avec le chemin et sans la valeur.
    let autre = demande_nominale(op, &json!({ "name": "Ethernet1", "mtu": 1500 }))?;
    let Err(diagnostic) = plan_egal_requete(&plan, &autre, &fragment, op) else {
        return Err("une valeur différente doit être refusée".into());
    };
    assert!(diagnostic.contains("Ethernet1"), "{diagnostic}");
    assert!(
        !diagnostic.contains("1500") && !diagnostic.contains("9000"),
        "{diagnostic}"
    );
    assert!(requete_egale_fragment(&autre, &fragment, op).is_err());

    // Ordre des opérations du plan : `delete` puis `update`.
    let mut inverse = plan.clone();
    inverse.operations.reverse();
    assert!(plan_egal_requete(&inverse, &recu, &fragment, op).is_err());

    // Nombre d'opérations.
    let mut en_plus = demande_nominale(op, &valeur)?;
    en_plus
        .suppressions
        .push(chemin("/interfaces/interface[name=Ethernet8]", op)?);
    assert!(plan_egal_requete(&plan, &en_plus, &fragment, op).is_err());
    assert!(requete_egale_fragment(&en_plus, &fragment, op).is_err());
    let mut en_moins = demande_nominale(op, &valeur)?;
    en_moins.suppressions.clear();
    assert!(plan_egal_requete(&plan, &en_moins, &fragment, op).is_err());

    // Chemin : comparaison structurelle (l'origine `native` vaut l'absence d'origine).
    let sans_origine = demande_nominale(None, &valeur)?;
    let plan_native = plan_nominal(Some("native"), ValeurAffichee::Json(valeur.clone()))?;
    assert_eq!(
        plan_egal_requete(&plan_native, &sans_origine, &fragment, None),
        Ok(())
    );
    // Une autre origine est un écart.
    let autre_origine = demande_nominale(Some("rfc7951"), &valeur)?;
    assert!(requete_egale_fragment(&autre_origine, &fragment, op).is_err());
    // Une autre clé de liste est un écart.
    let mut autre_cle = demande_nominale(op, &valeur)?;
    autre_cle.suppressions = vec![chemin("/interfaces/interface[name=Ethernet99]", op)?];
    assert!(requete_egale_fragment(&autre_cle, &fragment, op).is_err());

    // L'ordre des éléments d'un tableau compte.
    let tableau = OperationsFragment {
        suppressions: Vec::new(),
        remplacements: Vec::new(),
        mises_a_jour: vec![ValeurAChemin {
            chemin: "/a/b".to_string(),
            valeur: json!({ "x": [1, 2] }),
        }],
    };
    assert_eq!(
        requete_egale_fragment(&demande_tableau(&json!({ "x": [1, 2] }))?, &tableau, None),
        Ok(())
    );
    assert!(
        requete_egale_fragment(&demande_tableau(&json!({ "x": [2, 1] }))?, &tableau, None).is_err()
    );

    // Valeur masquée : jamais acceptée sans comparaison à la valeur du fragment.
    let masque = plan_nominal(op, ValeurAffichee::Masquee)?;
    assert_eq!(plan_egal_requete(&masque, &recu, &fragment, op), Ok(()));
    assert!(plan_egal_requete(&masque, &autre, &fragment, op).is_err());
    let fragment_vide = OperationsFragment::default();
    assert!(plan_egal_requete(&masque, &recu, &fragment_vide, op).is_err());

    // Plan en texte (gNMI) : une ligne par opération, ligne inconnue refusée.
    let texte = "delete openconfig:/interfaces/interface[name=Ethernet7]\n\
                 update openconfig:/interfaces/interface[name=Ethernet1]/config {\"mtu\":9000,\"name\":\"Ethernet1\"}\n";
    let lu = PlanAffiche::depuis_texte_gnmi(texte)?;
    assert_eq!(lu.operations.len(), 2);
    assert_eq!(
        lu.operations.first().map(|o| o.genre),
        Some(GenreAffiche::Suppression)
    );
    assert_eq!(
        lu.operations.get(1).map(|o| o.genre),
        Some(GenreAffiche::MiseAJour)
    );
    assert_eq!(
        lu.operations.get(1).and_then(|o| o.valeur.clone()),
        Some(ValeurAffichee::Json(valeur))
    );
    let attendu = chemin("/interfaces/interface[name=Ethernet7]", op)?;
    assert!(
        lu.operations
            .first()
            .is_some_and(|o| o.chemin.equivalent(&attendu))
    );
    assert!(matches!(
        PlanAffiche::depuis_texte_gnmi("supprimer tout le reste"),
        Err(ErreurTestkit::Protocole { .. })
    ));

    // XML : forme canonique (espaces, attributs, préfixes de noms).
    let a = canonique_xml(r#"<config xmlns="urn:ex"><a x="1" y="2">v</a></config>"#)?;
    let b = canonique_xml("<config xmlns=\"urn:ex\">\n  <a y=\"2\" x=\"1\">v</a>\n</config>")?;
    let c = canonique_xml(r#"<p:config xmlns:p="urn:ex"><p:a x="1" y="2">v</p:a></p:config>"#)?;
    let d = canonique_xml(r#"<config xmlns="urn:ex"><a x="1" y="2">w</a></config>"#)?;
    assert_eq!(a, b);
    assert_eq!(a, c);
    assert_ne!(a, d);
    assert!(matches!(
        canonique_xml("<a><b></a>"),
        Err(ErreurTestkit::Protocole { .. })
    ));
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k07_controle_suppression_residu() -> Res {
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let avant = banc.monde.verrou().config.clone();
    let r = banc.controle(ControleKit::Kit07).await?;
    assert_eq!(r.verdict, Verdict::Reussi, "{}", r.diagnostic);
    // Aucune configuration n'est laissée sur l'équipement.
    assert_eq!(banc.monde.verrou().config, avant);

    // Suppression qui laisse un résidu orphelin.
    let sale = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    sale.regler(|e| e.d.suppression_residuelle = true);
    let r = sale.controle(ControleKit::Kit07).await?;
    assert_eq!(r.verdict, Verdict::Echoue);

    // Fragment sans `retour_a_vide` : donnée absente du profil.
    let sans = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    ecrire(
        sans.racine(),
        "fragments/interface.yaml",
        FRAGMENT_SANS_RETOUR_NI_INVALIDE,
    )?;
    let r = sans.controle(ControleKit::Kit07).await?;
    assert_eq!(r.verdict, Verdict::NonApplicable);
    assert_eq!(
        r.raison_non_applicable,
        Some(RaisonNonApplicable::DonneeProfilAbsente)
    );
    Ok(())
}

fn defaut_non_atomique(e: &mut Etat) {
    e.d.non_atomique = true;
}

fn defaut_accepte_invalide(e: &mut Etat) {
    e.d.accepte_invalide = true;
}

fn defaut_refus_ailleurs(e: &mut Etat) {
    e.d.refus_ailleurs = true;
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k08_controle_non_atomicite_detectee() -> Res {
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let avant = banc.monde.verrou().config.clone();
    let r = banc.controle(ControleKit::Kit08).await?;
    assert_eq!(r.verdict, Verdict::Reussi, "{}", r.diagnostic);
    assert_eq!(banc.monde.verrou().config, avant);
    // Au moins l'application seule et la transaction refusée ont été reçues.
    assert!(banc.nb_set() >= 2);

    let defauts: Vec<(&str, Reglage)> = vec![
        ("changement partiel laissé", defaut_non_atomique),
        ("transaction invalide acceptée", defaut_accepte_invalide),
        (
            "refus qui ne vise pas l'opération invalide",
            defaut_refus_ailleurs,
        ),
    ];
    for (nom, regler) in defauts {
        let sale = Banc::gnmi(NatureCible::SimulateurTestkit)?;
        sale.regler(regler);
        let r = sale.controle(ControleKit::Kit08).await?;
        assert_eq!(r.verdict, Verdict::Echoue, "{nom}");
    }

    // Fragment sans `invalide` : donnée absente du profil.
    let sans = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    ecrire(
        sans.racine(),
        "fragments/interface.yaml",
        FRAGMENT_SANS_RETOUR_NI_INVALIDE,
    )?;
    let r = sans.controle(ControleKit::Kit08).await?;
    assert_eq!(r.verdict, Verdict::NonApplicable);
    assert_eq!(
        r.raison_non_applicable,
        Some(RaisonNonApplicable::DonneeProfilAbsente)
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k09_controle_confirmed_commit_manquant() -> Res {
    let banc = Banc::netconf(NatureCible::ImageConstructeur, PROFIL_NETCONF)?;
    assert!(banc.vu.commit_confirme);
    let r = banc.controle(ControleKit::Kit09).await?;
    assert_eq!(r.verdict, Verdict::Reussi, "{}", r.diagnostic);

    // Déclaré par le profil mais non annoncé par la cible.
    banc.regler(|e| e.d.commit_non_annonce = true);
    assert_eq!(
        banc.controle(ControleKit::Kit09).await?.verdict,
        Verdict::Echoue
    );
    // Annoncé mais non défait seul dans le délai.
    banc.regler(|e| {
        e.d.commit_non_annonce = false;
        e.d.commit_non_defait = true;
    });
    assert_eq!(
        banc.controle(ControleKit::Kit09).await?.verdict,
        Verdict::Echoue
    );

    // Profil sans commit confirmé : fonction non déclarée (ne compte pas comme contrôle manquant).
    let sans = Banc::netconf(
        NatureCible::ImageConstructeur,
        &PROFIL_NETCONF.replace("  commit_confirme: { delai_s: 120, persist: false }\n", ""),
    )?;
    assert!(!sans.vu.commit_confirme);
    let r = sans.controle(ControleKit::Kit09).await?;
    assert_eq!(r.verdict, Verdict::NonApplicable);
    assert_eq!(
        r.raison_non_applicable,
        Some(RaisonNonApplicable::FonctionNonDeclaree)
    );
    // Un profil gNMI non plus.
    let gnmi = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let r = gnmi.controle(ControleKit::Kit09).await?;
    assert_eq!(
        r.raison_non_applicable,
        Some(RaisonNonApplicable::FonctionNonDeclaree)
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k10_controle_ecart_non_detecte() -> Res {
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let r = banc.controle(ControleKit::Kit10).await?;
    assert_eq!(r.verdict, Verdict::Reussi, "{}", r.diagnostic);
    // Le kit a bien écrit hors bande, directement sur l'équipement.
    assert!(banc.monde.verrou().dernier_hors_bande.is_some());

    // Le serveur ne voit jamais l'écart.
    let aveugle = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    aveugle.regler(|e| e.d.synchro_aveugle = true);
    assert_eq!(
        aveugle.controle(ControleKit::Kit10).await?.verdict,
        Verdict::Echoue
    );
    // L'état de départ n'est pas « en synchro » : le défaut est nommé, ce n'est pas une preuve.
    let depart = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    depart.regler(|e| e.d.toujours_hors_synchro = true);
    assert_eq!(
        depart.controle(ControleKit::Kit10).await?.verdict,
        Verdict::Echoue
    );

    // Sans fragment : pas de chemin sûr à modifier.
    let sans = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let mut vu = sans.vu.clone();
    vu.fragments.clear();
    let r = executer_controle(
        ControleKit::Kit10,
        &sans.profil,
        &vu,
        &sans.cible,
        &sans.sonde,
        &sans.serveur,
        &sans.options,
    )
    .await?;
    assert_eq!(r.verdict, Verdict::NonApplicable);
    assert_eq!(
        r.raison_non_applicable,
        Some(RaisonNonApplicable::DonneeProfilAbsente)
    );
    Ok(())
}

// exigence: RFC6243-2.1.3-MUST-1
// exigence: RFC6243-2.1.3-MUST-2
// exigence: RFC6243-2.1.3-MUST-3
// exigence: RFC6243-2.1.3-MUST-4
// exigence: RFC6243-2.2.3-MUST-1
// exigence: RFC6243-2.3.1-MUST-1
// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k11_controle_with_defaults_faux() -> Res {
    let banc = Banc::netconf(NatureCible::ImageConstructeur, PROFIL_NETCONF)?;
    assert_eq!(banc.vu.mode_defauts.as_deref(), Some("trim"));
    let r = banc.controle(ControleKit::Kit11).await?;
    assert_eq!(r.verdict, Verdict::Reussi, "{}", r.diagnostic);

    // Le mode déclaré n'est pas annoncé par la cible (`with-defaults` de la RFC 6243).
    banc.regler(|e| e.capacites.modes_defauts = vec!["report-all".to_string()]);
    assert_eq!(
        banc.controle(ControleKit::Kit11).await?.verdict,
        Verdict::Echoue
    );
    // Annoncé mais non respecté : `trim` rend quand même les valeurs par défaut.
    banc.regler(|e| {
        e.capacites.modes_defauts = vec!["report-all".to_string(), "trim".to_string()];
        e.d.trim_ignore = true;
    });
    assert_eq!(
        banc.controle(ControleKit::Kit11).await?.verdict,
        Verdict::Echoue
    );

    // `report-all` déclaré : la cible doit rendre toutes les valeurs par défaut.
    let ra = Banc::netconf(
        NatureCible::ImageConstructeur,
        &PROFIL_NETCONF.replace("mode_defauts: trim", "mode_defauts: report-all"),
    )?;
    assert_eq!(ra.vu.mode_defauts.as_deref(), Some("report-all"));
    assert_eq!(
        ra.controle(ControleKit::Kit11).await?.verdict,
        Verdict::Reussi
    );

    // Profil gNMI, ou profil sans `mode_defauts` : fonction non déclarée.
    let gnmi = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let r = gnmi.controle(ControleKit::Kit11).await?;
    assert_eq!(r.verdict, Verdict::NonApplicable);
    assert_eq!(
        r.raison_non_applicable,
        Some(RaisonNonApplicable::FonctionNonDeclaree)
    );
    let sans = Banc::netconf(
        NatureCible::ImageConstructeur,
        &PROFIL_NETCONF.replace("mode_defauts: trim\n", ""),
    )?;
    let r = sans.controle(ControleKit::Kit11).await?;
    assert_eq!(
        r.raison_non_applicable,
        Some(RaisonNonApplicable::FonctionNonDeclaree)
    );
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn k12_controle_resilience_panne_muet() -> Res {
    // Nominal : le serveur rend une erreur de délai, reste disponible, la cible est remise en voix.
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let debut = Instant::now();
    let r = banc.controle(ControleKit::Kit12).await?;
    assert_eq!(r.verdict, Verdict::Reussi, "{}", r.diagnostic);
    assert!(debut.elapsed() < Duration::from_secs(30));
    assert!(
        !banc.monde.verrou().muet,
        "la cible doit être remise en voix"
    );

    // Serveur qui ne répond plus : le contrôle conclut à l'échec dans ses délais.
    let bloque = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    bloque.regler(|e| e.d.serveur_bloque_si_muet = true);
    let debut = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(40), bloque.controle(ControleKit::Kit12))
        .await
        .map_err(|_| "KIT-12 s'est lui-même bloqué sur un serveur muet")??;
    assert_eq!(r.verdict, Verdict::Echoue);
    assert!(
        debut.elapsed() < Duration::from_secs(30),
        "le délai du contrôle doit être tenu"
    );
    assert!(
        !bloque.monde.verrou().muet,
        "la cible est remise en voix même après un échec"
    );

    // Serveur qui tombe pendant le mutisme.
    let tombe = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    tombe.regler(|e| e.d.serveur_indisponible_si_muet = true);
    let r = tombe.controle(ControleKit::Kit12).await?;
    assert_eq!(r.verdict, Verdict::Echoue);
    assert!(!tombe.monde.verrou().muet);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k13_controle_openconfig_non_supporte() -> Res {
    let mut banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    // Profil sans section `openconfig` : fonction non déclarée.
    assert!(banc.vu.fonctions_openconfig.is_empty());
    let r = banc.controle(ControleKit::Kit13).await?;
    assert_eq!(r.verdict, Verdict::NonApplicable);
    assert_eq!(
        r.raison_non_applicable,
        Some(RaisonNonApplicable::FonctionNonDeclaree)
    );

    // Fonction déclarée et réellement prise en charge : le fragment s'applique et se relit.
    banc.vu.fonctions_openconfig = vec!["interfaces".to_string()];
    let r = banc.controle(ControleKit::Kit13).await?;
    assert_eq!(r.verdict, Verdict::Reussi, "{}", r.diagnostic);

    // Fonction déclarée mais non prise en charge : l'écriture est acceptée puis ne se relit pas.
    banc.regler(|e| e.d.ecriture_perdue = true);
    let r = banc.controle(ControleKit::Kit13).await?;
    assert_eq!(r.verdict, Verdict::Echoue);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k14_mesure_performance_informative() -> Res {
    let mut banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    banc.regler(|e| e.d.latence_lecture_ms = 200);
    banc.options.controles = Some(vec![ControleKit::Kit14]);
    let rapport = banc.audit().await?;
    assert_eq!(rapport.controles().len(), 1);
    let kit14 = rapport.controles().first().map(|c| (c.controle, c.verdict));
    assert_eq!(kit14, Some((ControleKit::Kit14, Verdict::Reussi)));
    let mesure = rapport.mesures().lecture_complete_ms;
    assert!(mesure.is_some_and(|ms| ms >= 150), "{mesure:?}");
    // Une lecture lente n'est jamais bloquante ; l'audit est partiel.
    assert_eq!(rapport.code_sortie(), 0);
    assert!(rapport.partiel());
    assert_eq!(rapport.niveau_attribue(), None);

    // Même une lecture qui échoue ne fait pas échouer l'informatif.
    let casse = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    casse.regler(|e| e.d.lecture_en_erreur = true);
    let r = casse.controle(ControleKit::Kit14).await?;
    assert_ne!(r.verdict, Verdict::Echoue);
    assert!(!ControleKit::Kit14.obligatoire());
    Ok(())
}

// =============================================================================================
// Niveaux de support
// =============================================================================================

const TROIS_NATURES: [NatureCible; 3] = [
    NatureCible::SimulateurTestkit,
    NatureCible::ImageConstructeur,
    NatureCible::MaterielReel,
];

fn assert_niveaux_attendus(
    rapport: &RapportConformite,
    atteint: NiveauSupport,
    attribue: Option<NiveauSupport>,
    certification: EtatCertification,
) {
    assert_eq!(rapport.niveau_atteint(), atteint);
    assert_eq!(rapport.niveau_attribue(), attribue);
    assert_eq!(rapport.certification(), certification);
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n01_statut_communautaire_sur_simulateur() -> Res {
    let banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    let rapport = banc.audit().await?;
    // Les 14 contrôles, dans l'ordre ; aucun échec ; les seuls « non applicable » sont des fonctions
    // non déclarées (un contrôle manquant ramènerait à `communautaire` pour une autre raison).
    let codes: Vec<String> = rapport
        .controles()
        .iter()
        .map(|c| c.controle.code())
        .collect();
    let attendus: Vec<String> = ControleKit::tous().iter().map(ControleKit::code).collect();
    assert_eq!(codes, attendus);
    for c in rapport.controles() {
        assert_ne!(
            c.verdict,
            Verdict::Echoue,
            "{} : {}",
            c.controle.code(),
            c.diagnostic
        );
        if c.verdict == Verdict::NonApplicable {
            assert_eq!(
                c.raison_non_applicable,
                Some(RaisonNonApplicable::FonctionNonDeclaree)
            );
        }
    }
    assert!(!rapport.partiel());
    assert_eq!(rapport.code_sortie(), 0);
    assert_niveaux_attendus(
        &rapport,
        NiveauSupport::Communautaire,
        Some(NiveauSupport::Communautaire),
        EtatCertification::Aucune,
    );
    // Le plafond autonome du kit est `simulateur`.
    assert_eq!(NiveauSupport::plafond_autonome(), NiveauSupport::Simulateur);
    // Fonction pure : un simulateur du testkit ne dépasse jamais `communautaire`.
    let niveaux = calculer_niveaux(NatureCible::SimulateurTestkit, &tous_reussis(), false);
    assert_eq!(
        niveaux,
        (
            NiveauSupport::Communautaire,
            Some(NiveauSupport::Communautaire),
            EtatCertification::Aucune
        )
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n02_statut_teste_simulateur_sur_image() -> Res {
    let banc = Banc::gnmi(NatureCible::ImageConstructeur)?;
    let rapport = banc.audit().await?;
    for c in rapport.controles() {
        assert_ne!(
            c.verdict,
            Verdict::Echoue,
            "{} : {}",
            c.controle.code(),
            c.diagnostic
        );
    }
    assert_eq!(rapport.cible().nature, NatureCible::ImageConstructeur);
    assert_eq!(rapport.cible().reference.as_deref(), Some("banc:1.0"));
    assert_niveaux_attendus(
        &rapport,
        NiveauSupport::Simulateur,
        Some(NiveauSupport::Simulateur),
        EtatCertification::Aucune,
    );
    // Image : la preuve de KIT-06 est celle de l'effet, écrite comme telle.
    let kit06 = rapport
        .controles()
        .iter()
        .find(|c| c.controle == ControleKit::Kit06);
    assert_eq!(
        kit06.and_then(|c| c.niveau_preuve),
        Some(NiveauPreuve::EffetRelu)
    );
    let niveaux = calculer_niveaux(NatureCible::ImageConstructeur, &tous_reussis(), false);
    assert_eq!(
        niveaux,
        (
            NiveauSupport::Simulateur,
            Some(NiveauSupport::Simulateur),
            EtatCertification::Aucune
        )
    );
    // Le niveau déclaré par le profil n'entre pas dans le calcul (`communautaire` ici).
    assert_eq!(rapport.niveau_declare(), Some(NiveauSupport::Communautaire));
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n03_statut_certifie_exige_signature() -> Res {
    let banc = Banc::gnmi(NatureCible::MaterielReel)?;
    let rapport = banc.audit().await?;
    // Matériel réel : `certifie` est proposé, jamais attribué ; l'état « proposée » = attente d'un humain.
    assert_niveaux_attendus(
        &rapport,
        NiveauSupport::Certifie,
        None,
        EtatCertification::Proposee,
    );
    assert_eq!(rapport.code_sortie(), 0);
    let niveaux = calculer_niveaux(NatureCible::MaterielReel, &tous_reussis(), false);
    assert_eq!(
        niveaux,
        (NiveauSupport::Certifie, None, EtatCertification::Proposee)
    );

    // Le registre garde son niveau et reçoit une proposition en attente de signature.
    let registre = banc.registre();
    let empreinte = empreinte_profil(&banc.profil)?;
    mettre_a_jour_registre(&registre, &rapport)?;
    let v = lire_registre(&registre)?;
    let entree = v["profils"]["banc-gnmi"].clone();
    assert_eq!(entree["niveau"], json!("communautaire"));
    assert_eq!(entree["proposition"]["niveau"], json!("certifie"));
    assert_eq!(entree["proposition"]["en_attente_signature"], json!(true));
    assert_eq!(
        entree["proposition"]["rapport_sha256"],
        json!(rapport.empreinte_proposee()?)
    );
    assert!(entree.get("signature_humaine").is_none_or(Value::is_null));
    assert_eq!(
        etat_profil_registre(&registre, "banc-gnmi", &empreinte)?,
        EtatProfilRegistre::AJour {
            niveau: NiveauSupport::Communautaire
        }
    );

    // La signature humaine est exigée : sans elle (ou avec une signature qui ne couvre pas
    // exactement ce rapport et ce profil), rien ne s'écrit.
    let avant = std::fs::read(&registre)?;
    let signature = SignatureHumaine {
        signataire: "Camille Test".to_string(),
        date: "2026-11-20T10:00:00Z".to_string(),
        empreinte_profil: empreinte.clone(),
        empreinte_rapport: rapport.empreinte_proposee()?,
    };
    let autorises = vec!["Camille Test".to_string()];
    // Liste de signataires vide : refus (en J5 `certifie` reste manuel).
    assert!(matches!(
        appliquer_signature_humaine(&registre, &banc.profil, &signature, &[]),
        Err(ErreurTestkit::Signature { .. })
    ));
    assert_eq!(std::fs::read(&registre)?, avant);
    // Signataire non autorisé.
    let autre = vec!["Autre Personne".to_string()];
    assert!(matches!(
        appliquer_signature_humaine(&registre, &banc.profil, &signature, &autre),
        Err(ErreurTestkit::Signature { .. })
    ));
    assert_eq!(std::fs::read(&registre)?, avant);
    // Empreinte de rapport qui n'est pas celle de la proposition.
    let mauvais_rapport = SignatureHumaine {
        empreinte_rapport: "0".repeat(64),
        ..signature.clone()
    };
    assert!(
        appliquer_signature_humaine(&registre, &banc.profil, &mauvais_rapport, &autorises).is_err()
    );
    assert_eq!(std::fs::read(&registre)?, avant);
    // Empreinte de profil qui n'est pas celle du dossier.
    let mauvais_profil = SignatureHumaine {
        empreinte_profil: "0".repeat(64),
        ..signature.clone()
    };
    assert!(
        appliquer_signature_humaine(&registre, &banc.profil, &mauvais_profil, &autorises).is_err()
    );
    assert_eq!(std::fs::read(&registre)?, avant);
    // Profil modifié depuis l'audit : une signature correcte ne le certifie pas.
    ecrire(banc.racine(), "ajout-apres-audit.txt", "modification\n")?;
    assert!(appliquer_signature_humaine(&registre, &banc.profil, &signature, &autorises).is_err());
    assert_eq!(std::fs::read(&registre)?, avant);
    std::fs::remove_file(banc.racine().join("ajout-apres-audit.txt"))?;

    // Signature complète d'une personne autorisée : `certifie`, signature consignée, proposition retirée.
    appliquer_signature_humaine(&registre, &banc.profil, &signature, &autorises)?;
    let v = lire_registre(&registre)?;
    let entree = v["profils"]["banc-gnmi"].clone();
    assert_eq!(entree["niveau"], json!("certifie"));
    assert_eq!(
        entree["signature_humaine"]["signataire"],
        json!("Camille Test")
    );
    assert_eq!(
        entree["signature_humaine"]["empreinte_profil"],
        json!(empreinte)
    );
    assert!(entree.get("proposition").is_none_or(Value::is_null));
    assert_eq!(
        etat_profil_registre(&registre, "banc-gnmi", &empreinte)?,
        EtatProfilRegistre::AJour {
            niveau: NiveauSupport::Certifie
        }
    );
    // Un nouvel audit réussi, même profil : `certifie` et sa signature restent.
    let nouveau = banc.audit().await?;
    mettre_a_jour_registre(&registre, &nouveau)?;
    let v = lire_registre(&registre)?;
    assert_eq!(v["profils"]["banc-gnmi"]["niveau"], json!("certifie"));
    assert_eq!(
        v["profils"]["banc-gnmi"]["signature_humaine"]["signataire"],
        json!("Camille Test")
    );

    // Le fichier `signature-certification.yaml` : quatre champs, rien d'autre.
    let yaml = format!(
        "signataire: \"Camille Test\"\ndate: \"2026-11-20T10:00:00Z\"\nempreinte_profil: \"{empreinte}\"\nempreinte_rapport: \"{}\"\n",
        "d".repeat(64)
    );
    let lue = SignatureHumaine::depuis_yaml(&yaml)?;
    assert_eq!(lue.signataire, "Camille Test");
    assert_eq!(lue.empreinte_rapport, "d".repeat(64));
    assert!(SignatureHumaine::depuis_yaml(&format!("{yaml}champ_inconnu: 1\n")).is_err());
    assert!(
        SignatureHumaine::depuis_yaml(&yaml.replace("signataire: \"Camille Test\"\n", "")).is_err()
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n04_echec_obligatoire_abaisse_statut() -> Res {
    // Bout en bout : une écriture perdue fait échouer un contrôle obligatoire, sur chaque nature.
    for nature in TROIS_NATURES {
        let banc = Banc::gnmi(nature)?;
        banc.regler(|e| e.d.ecriture_perdue = true);
        let rapport = banc.audit().await?;
        assert!(
            rapport
                .controles()
                .iter()
                .any(|c| c.controle.obligatoire() && c.verdict == Verdict::Echoue)
        );
        assert_eq!(rapport.code_sortie(), 1);
        assert_niveaux_attendus(
            &rapport,
            NiveauSupport::Communautaire,
            Some(NiveauSupport::Communautaire),
            EtatCertification::Aucune,
        );
    }

    // Fonction pure : chaque contrôle obligatoire en échec, sur chaque nature.
    for nature in TROIS_NATURES {
        for c in ControleKit::tous()
            .into_iter()
            .filter(ControleKit::obligatoire)
        {
            let liste = avec_verdict(tous_reussis(), c, Verdict::Echoue);
            let niveaux = calculer_niveaux(nature, &liste, false);
            assert_eq!(
                niveaux,
                (
                    NiveauSupport::Communautaire,
                    Some(NiveauSupport::Communautaire),
                    EtatCertification::Aucune
                ),
                "{nature:?} {}",
                c.code()
            );
        }
    }
    // L'échec du seul contrôle informatif ne change rien (code de sortie 0, niveau gardé).
    let liste = avec_verdict(tous_reussis(), ControleKit::Kit14, Verdict::Echoue);
    let (atteint, _, _) = calculer_niveaux(NatureCible::ImageConstructeur, &liste, false);
    assert_eq!(atteint, NiveauSupport::Simulateur);
    let rapport = rapport_synth(
        "p",
        &"a".repeat(64),
        NatureCible::ImageConstructeur,
        liste,
        false,
    )?;
    assert_eq!(rapport.code_sortie(), 0);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[test]
fn n05_controle_manquant_ou_partiel_abaisse_statut() -> Res {
    let communautaire = (
        NiveauSupport::Communautaire,
        Some(NiveauSupport::Communautaire),
        EtatCertification::Aucune,
    );
    // Non applicable pour une autre raison que « fonction non déclarée » : contrôle manquant.
    for raison in [
        RaisonNonApplicable::DonneeProfilAbsente,
        RaisonNonApplicable::CibleInadaptee,
    ] {
        let mut liste = tous_reussis();
        liste.retain(|r| r.controle != ControleKit::Kit07);
        liste.push(ResultatControle {
            raison_non_applicable: Some(raison),
            ..resultat(ControleKit::Kit07, Verdict::NonApplicable)
        });
        liste.sort_by_key(|r| r.controle);
        assert_eq!(
            calculer_niveaux(NatureCible::ImageConstructeur, &liste, false),
            communautaire,
            "{raison:?}"
        );
        assert_eq!(
            calculer_niveaux(NatureCible::MaterielReel, &liste, false),
            communautaire,
            "{raison:?}"
        );
    }
    // Fonction non déclarée : le droit au niveau `simulateur` reste.
    let liste = avec_verdict(tous_reussis(), ControleKit::Kit09, Verdict::NonApplicable);
    assert_eq!(
        calculer_niveaux(NatureCible::ImageConstructeur, &liste, false),
        (
            NiveauSupport::Simulateur,
            Some(NiveauSupport::Simulateur),
            EtatCertification::Aucune
        )
    );
    // Contrôle obligatoire absent de la liste.
    let mut incomplet = tous_reussis();
    incomplet.retain(|r| r.controle != ControleKit::Kit13);
    assert_eq!(
        calculer_niveaux(NatureCible::ImageConstructeur, &incomplet, false),
        communautaire
    );
    // Audit partiel : le registre n'est pas touché (rien n'est attribué).
    assert_eq!(
        calculer_niveaux(NatureCible::ImageConstructeur, &tous_reussis(), true),
        (
            NiveauSupport::Communautaire,
            None,
            EtatCertification::Aucune
        )
    );
    assert_eq!(
        calculer_niveaux(NatureCible::MaterielReel, &tous_reussis(), true),
        (
            NiveauSupport::Communautaire,
            None,
            EtatCertification::Aucune
        )
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n06_la_nature_vient_de_la_sonde() -> Res {
    // Un simulateur ne peut pas se faire passer pour une image (ni pour du matériel).
    let mut banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    for cible in [
        cible_de(NatureCible::ImageConstructeur, TransportCible::Gnmi),
        cible_de(NatureCible::MaterielReel, TransportCible::Gnmi),
    ] {
        banc.cible = cible;
        assert!(matches!(
            banc.audit().await,
            Err(ErreurTestkit::Configuration { .. })
        ));
    }
    // Et l'inverse : une cible « simulateur » devant une sonde d'image est refusée aussi.
    let mut image = Banc::gnmi(NatureCible::ImageConstructeur)?;
    image.cible = cible_de(NatureCible::SimulateurTestkit, TransportCible::Gnmi);
    assert!(matches!(
        image.audit().await,
        Err(ErreurTestkit::Configuration { .. })
    ));
    // Options invalides : secret trop court, délai nul, horodatage mal formé.
    let mut court = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    court.options.secrets_connus = vec![SecretGnmi::nouveau("xy!7")];
    let Err(erreur) = court.audit().await else {
        return Err("un secret de moins de 6 octets doit être refusé".into());
    };
    assert!(matches!(erreur, ErreurTestkit::Configuration { .. }));
    assert!(!erreur.to_string().contains("xy!7"));
    assert!(court.options.verifier().is_err());
    let mut nul = options_de_test();
    nul.delai_controle = Duration::ZERO;
    assert!(nul.verifier().is_err());
    let mut nul = options_de_test();
    nul.delai_muet = Duration::ZERO;
    assert!(nul.verifier().is_err());
    let mut mal = options_de_test();
    mal.horodatage = Some("hier soir".to_string());
    assert!(mal.verifier().is_err());
    assert!(options_de_test().verifier().is_ok());
    Ok(())
}

// =============================================================================================
// Rapports et registre
// =============================================================================================

fn formes(secret: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let json = serde_json::to_string(secret)?;
    let echappe = json.trim_matches('"').to_string();
    let mut pourcent = String::new();
    for b in secret.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            pourcent.push(char::from(b));
        } else {
            pourcent.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(vec![secret.to_string(), echappe, pourcent])
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn r01_rapport_sans_secret() -> Res {
    let s1 = "Pa\"ss\\w/rd&=+ 42";
    let s2 = "Mot\u{1}Passe-Test";
    let mut toutes = formes(s1)?;
    toutes.extend(formes(s2)?);
    let secrets = vec![SecretGnmi::nouveau(s1), SecretGnmi::nouveau(s2)];

    // Le faux serveur et la fausse cible laissent fuiter les secrets partout où ils le peuvent :
    // message d'application, erreur de négociation, erreur de schéma ; un fichier du profil en porte un.
    let fuite = format!(
        "{} | jeton=autre-valeur-88 | password=valeur-non-declaree-77",
        toutes.join(" | ")
    );
    let mut banc = Banc::gnmi(NatureCible::SimulateurTestkit)?;
    banc.options.secrets_connus = secrets.clone();
    banc.regler(|e| {
        e.d.fuite = Some(fuite);
        e.d.schema_en_erreur = true;
        e.d.capacites_en_erreur = true;
    });
    ecrire(
        banc.racine(),
        "LISEZMOI.md",
        &format!("mot de passe du banc : {s1}\n"),
    )?;
    let rapport = banc.audit().await?;
    let json = rapport.vers_json()?;
    let markdown = rapport.vers_markdown();
    let debogage = format!("{rapport:?}");
    for forme in &toutes {
        assert!(!json.contains(forme), "JSON : {forme}");
        assert!(!markdown.contains(forme), "Markdown : {forme}");
        assert!(!debogage.contains(forme), "Debug : {forme}");
    }
    for interdit in [
        "valeur-non-declaree-77",
        "autre-valeur-88",
        "NOS_VARIABLE_MOT_DE_PASSE_TEST",
    ] {
        assert!(!json.contains(interdit), "JSON : {interdit}");
        assert!(!markdown.contains(interdit), "Markdown : {interdit}");
    }
    for c in rapport.controles() {
        for forme in &toutes {
            assert!(!c.diagnostic.contains(forme));
            assert!(c.preuves.iter().all(|p| !p.resume.contains(forme)));
        }
        // Les résumés de preuve sont bornés (2 048 caractères) et portent une empreinte.
        assert!(
            c.preuves
                .iter()
                .all(|p| p.resume.chars().count() <= 2048 && est_sha256(&p.sha256))
        );
    }
    // KIT-02 a vu le secret dans le profil ; le rapport l'écrit sans le recopier.
    let kit02 = rapport
        .controles()
        .iter()
        .find(|c| c.controle == ControleKit::Kit02);
    assert_eq!(kit02.map(|c| c.verdict), Some(Verdict::Echoue));
    assert!(rapport.verifier_sans_secret(&secrets).is_ok());

    // `masquer_secrets` : trois formes, mots de la liste unique jusqu'à la fin de ligne, secrets
    // trop courts ignorés.
    for forme in &toutes {
        let masque = masquer_secrets(&format!("avant {forme} après"), &secrets);
        assert!(!masque.contains(forme), "{forme}");
        assert!(masque.contains("***"), "{forme}");
        assert!(
            masque.starts_with("avant ") && masque.ends_with(" après"),
            "{masque}"
        );
    }
    let ligne = masquer_secrets("user=a password=valeur-x-123\nsuite sans secret", &[]);
    assert!(!ligne.contains("valeur-x-123"), "{ligne}");
    assert!(ligne.contains("suite sans secret"), "{ligne}");
    for mot in MOTS_SECRETS {
        let m = masquer_secrets(
            &format!("x {} = valeur-secrete-999", mot.to_uppercase()),
            &[],
        );
        assert!(!m.contains("valeur-secrete-999"), "{mot} : {m}");
    }
    let court = masquer_secrets("le mot abc reste", &[SecretGnmi::nouveau("abc")]);
    assert_eq!(court, "le mot abc reste");
    assert_eq!(masquer_secrets("", &secrets), "");
    assert_eq!(
        masquer_secrets("rien à cacher ici", &secrets),
        "rien à cacher ici"
    );

    // Un rapport dont un diagnostic porte un secret : refusé à la construction, ou écrit masqué.
    let mut liste = tous_reussis();
    if let Some(r) = liste.first_mut() {
        r.diagnostic = format!("échec avec {s1} et password=valeur-non-declaree-77");
    }
    match rapport_synth(
        "p",
        &"a".repeat(64),
        NatureCible::ImageConstructeur,
        liste,
        false,
    ) {
        Err(e) => assert!(matches!(e, ErreurTestkit::Configuration { .. })),
        Ok(r) => {
            let texte = format!("{}{}", r.vers_json()?, r.vers_markdown());
            assert!(!texte.contains(s1));
            assert!(!texte.contains("valeur-non-declaree-77"));
        }
    }
    Ok(())
}

// exigence: BRIEF-PROD-4
#[test]
fn r02_mise_a_jour_registre_ciblee() -> Res {
    let dossier = Dossier::nouveau()?;
    let registre = dossier.chemin().join("registre.yaml");
    let empreinte = "e".repeat(64);
    let rapport = rapport_synth(
        "gamma-profil",
        &empreinte,
        NatureCible::ImageConstructeur,
        avec_verdict(tous_reussis(), ControleKit::Kit09, Verdict::NonApplicable),
        false,
    )?;

    // Registre absent : créé, version 1, une entrée.
    mettre_a_jour_registre(&registre, &rapport)?;
    let v = lire_registre(&registre)?;
    assert_eq!(v["version_format"], json!(1));
    let g = v["profils"]["gamma-profil"].clone();
    assert_eq!(g["niveau"], json!("simulateur"));
    assert_eq!(g["empreinte_profil"], json!(empreinte));
    assert_eq!(g["cible"], json!("image-constructeur"));
    assert_eq!(g["a_revalider"], json!(false));
    assert_eq!(g["controles"]["reussis"], json!(13));
    assert_eq!(g["controles"]["echoues"], json!(0));
    assert_eq!(g["controles"]["non_applicables"], json!(1));
    assert_eq!(
        g["rapport_sha256"],
        json!(sha_hex(rapport.vers_json()?.as_bytes()))
    );
    assert!(g.get("signature_humaine").is_none_or(Value::is_null));

    // Registre déjà peuplé : les autres entrées gardent contenu et ordre.
    let a = "a".repeat(64);
    let b = "9".repeat(64);
    let texte = registre_yaml(&[
        entree_registre("alpha-profil", "simulateur", &a, false),
        entree_registre("beta-profil", "communautaire", &b, false),
    ]);
    let peuple = dossier.chemin().join("peuple.yaml");
    std::fs::write(&peuple, texte)?;
    let avant = lire_registre(&peuple)?;
    mettre_a_jour_registre(&peuple, &rapport)?;
    let apres = lire_registre(&peuple)?;
    assert_eq!(
        apres["profils"]["alpha-profil"],
        avant["profils"]["alpha-profil"]
    );
    assert_eq!(
        apres["profils"]["beta-profil"],
        avant["profils"]["beta-profil"]
    );
    assert_eq!(
        apres["profils"]["gamma-profil"]["niveau"],
        json!("simulateur")
    );
    let fichier = std::fs::read_to_string(&peuple)?;
    let (pa, pb, pg) = (
        fichier.find("alpha-profil:"),
        fichier.find("beta-profil:"),
        fichier.find("gamma-profil:"),
    );
    assert!(pa.is_some() && pb.is_some() && pg.is_some());
    assert!(
        pa < pb && pb < pg,
        "l'ordre des entrées est conservé, la nouvelle est à la suite"
    );

    // Idempotent : refaire le même audit ne change pas le reste.
    mettre_a_jour_registre(&peuple, &rapport)?;
    let encore = lire_registre(&peuple)?;
    assert_eq!(
        encore["profils"]["alpha-profil"],
        avant["profils"]["alpha-profil"]
    );
    assert_eq!(
        encore["profils"]["gamma-profil"],
        apres["profils"]["gamma-profil"]
    );
    // Écriture atomique : aucun fichier temporaire ne reste à côté du registre.
    let mut noms: Vec<String> = std::fs::read_dir(dossier.chemin())?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    noms.sort();
    assert_eq!(
        noms,
        vec!["peuple.yaml".to_string(), "registre.yaml".to_string()]
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[test]
fn r03_invalidation_sur_changement_empreinte() -> Res {
    let dossier = Dossier::nouveau()?;
    let racine = dossier.chemin().join("profils").join("profil-a");
    ecrire(&racine, "profil.yaml", PROFIL_GNMI)?;
    ecrire(&racine, "fragments/interface.yaml", FRAGMENT_INTERFACE)?;
    let profil = CheminProfil::nouveau(&racine);
    let e1 = empreinte_profil(&profil)?;
    assert!(est_sha256(&e1), "{e1}");
    assert_eq!(e1, empreinte_profil(&profil)?, "déterministe");

    // Sensible au contenu, au nom et au découpage nom/contenu ; insensible à la signature seule.
    ecrire(
        &racine,
        "fragments/interface.yaml",
        &format!("{FRAGMENT_INTERFACE}# modifié\n"),
    )?;
    let e2 = empreinte_profil(&profil)?;
    assert_ne!(e1, e2);
    ecrire(&racine, "fragments/interface.yaml", FRAGMENT_INTERFACE)?;
    assert_eq!(
        e1,
        empreinte_profil(&profil)?,
        "revenir au contenu d'origine rend la même empreinte"
    );
    ecrire(&racine, "signature-certification.yaml", "signataire: x\n")?;
    assert_eq!(
        e1,
        empreinte_profil(&profil)?,
        "la signature est exclue de l'empreinte"
    );
    std::fs::remove_file(racine.join("signature-certification.yaml"))?;
    ecrire(&racine, "autre.txt", "contenu")?;
    let e3 = empreinte_profil(&profil)?;
    assert_ne!(e1, e3, "un fichier ajouté change l'empreinte");
    std::fs::remove_file(racine.join("autre.txt"))?;
    // `ab` + `c` n'est pas `a` + `bc` : chemin, longueur et octets sont délimités.
    let d1 = dossier.chemin().join("d1");
    let d2 = dossier.chemin().join("d2");
    ecrire(&d1, "ab", "c")?;
    ecrire(&d2, "a", "bc")?;
    assert_ne!(
        empreinte_profil(&CheminProfil::nouveau(&d1))?,
        empreinte_profil(&CheminProfil::nouveau(&d2))?
    );
    // Limites : plus de 256 fichiers, ou un fichier de plus de 1 Mio : erreur.
    let trop = dossier.chemin().join("trop");
    for i in 0..257 {
        ecrire(&trop, &format!("f{i:03}.txt"), "x")?;
    }
    assert!(empreinte_profil(&CheminProfil::nouveau(&trop)).is_err());
    let gros = dossier.chemin().join("gros");
    ecrire(&gros, "gros.bin", &"x".repeat(1024 * 1024 + 1))?;
    assert!(empreinte_profil(&CheminProfil::nouveau(&gros)).is_err());

    // État dans le registre : absent, à jour, à revalider, incohérent.
    let registre = dossier.chemin().join("profils").join("registre.yaml");
    assert_eq!(
        etat_profil_registre(&registre, "profil-a", &e1)?,
        EtatProfilRegistre::Absent
    );
    let rapport = rapport_synth(
        "profil-a",
        &e1,
        NatureCible::ImageConstructeur,
        tous_reussis(),
        false,
    )?;
    mettre_a_jour_registre(&registre, &rapport)?;
    assert_eq!(
        etat_profil_registre(&registre, "profil-a", &e1)?,
        EtatProfilRegistre::AJour {
            niveau: NiveauSupport::Simulateur
        }
    );
    assert_eq!(
        etat_profil_registre(&registre, "autre-profil", &e1)?,
        EtatProfilRegistre::Absent
    );
    // Le dossier change : le niveau inscrit n'est plus une preuve.
    assert_eq!(
        etat_profil_registre(&registre, "profil-a", &e2)?,
        EtatProfilRegistre::ARevalider {
            niveau_precedent: NiveauSupport::Simulateur
        }
    );

    // `certifie` écrit à la main sans signature, ou avec une signature d'un autre profil : incohérent.
    let sans_signature = dossier.chemin().join("sans.yaml");
    std::fs::write(
        &sans_signature,
        registre_yaml(&[entree_registre("profil-a", "certifie", &e1, false)]),
    )?;
    assert!(matches!(
        etat_profil_registre(&sans_signature, "profil-a", &e1)?,
        EtatProfilRegistre::Incoherent { .. }
    ));
    let signe = dossier.chemin().join("signe.yaml");
    std::fs::write(
        &signe,
        registre_yaml(&[entree_registre("profil-a", "certifie", &e1, true)]),
    )?;
    assert_eq!(
        etat_profil_registre(&signe, "profil-a", &e1)?,
        EtatProfilRegistre::AJour {
            niveau: NiveauSupport::Certifie
        }
    );
    assert_eq!(
        etat_profil_registre(&signe, "profil-a", &e2)?,
        EtatProfilRegistre::ARevalider {
            niveau_precedent: NiveauSupport::Certifie
        }
    );
    let faux = dossier.chemin().join("faux.yaml");
    let texte = registre_yaml(&[entree_registre("profil-a", "certifie", &e1, true)]).replacen(
        &format!("empreinte_profil: \"{e1}\"\n      empreinte_rapport"),
        &format!(
            "empreinte_profil: \"{}\"\n      empreinte_rapport",
            "7".repeat(64)
        ),
        1,
    );
    std::fs::write(&faux, texte)?;
    assert!(matches!(
        etat_profil_registre(&faux, "profil-a", &e1)?,
        EtatProfilRegistre::Incoherent { .. }
    ));
    // Registre illisible : erreur, pas un état.
    let casse = dossier.chemin().join("casse.yaml");
    std::fs::write(&casse, "profils: [pas fermé\n")?;
    assert!(etat_profil_registre(&casse, "profil-a", &e1).is_err());
    Ok(())
}

fn retouche_niveau_atteint(v: &mut Value) {
    v["niveau_atteint"] = json!("simulateur");
}

fn retouche_niveau_attribue(v: &mut Value) {
    v["niveau_attribue"] = json!("simulateur");
}

fn retouche_certifie(v: &mut Value) {
    v["niveau_atteint"] = json!("certifie");
}

fn retouche_verdict(v: &mut Value) {
    v["controles"][4]["verdict"] = json!("reussi");
}

fn retouche_certification(v: &mut Value) {
    v["certification"]["etat"] = json!("proposee");
}

fn retouche_version(v: &mut Value) {
    v["version_format"] = json!(99);
}

// exigence: BRIEF-PROD-4
#[test]
fn r04_rapport_json_retouche_refuse() -> Res {
    let empreinte = "a".repeat(64);
    let echec = avec_verdict(tous_reussis(), ControleKit::Kit05, Verdict::Echoue);
    let rapport = rapport_synth(
        "p",
        &empreinte,
        NatureCible::ImageConstructeur,
        echec,
        false,
    )?;
    assert_eq!(rapport.version_format(), 1);
    assert_eq!(rapport.version_kit(), nos_testkit::conformite::VERSION_KIT);
    assert_eq!(rapport.horodatage(), HORODATAGE);
    assert_eq!(rapport.profil().nom, "p");
    assert_eq!(rapport.controles().len(), 14);

    // Aller-retour fidèle.
    let texte = rapport.vers_json()?;
    assert_eq!(RapportConformite::depuis_json(&texte)?, rapport);
    let v: Value = serde_json::from_str(&texte)?;
    assert_eq!(v["controles"].as_array().map(Vec::len), Some(14));
    assert_eq!(v["niveau_atteint"], json!("communautaire"));
    assert_eq!(v["certification"]["etat"], json!("aucune"));

    // Un JSON retouché pour afficher un niveau plus haut est refusé (les niveaux sont recalculés).
    let retouches: Vec<(&str, Retouche)> = vec![
        ("niveau atteint", retouche_niveau_atteint),
        ("niveau attribué", retouche_niveau_attribue),
        ("certifié", retouche_certifie),
        ("verdict", retouche_verdict),
        ("certification", retouche_certification),
        ("version de format", retouche_version),
    ];
    for (nom, retouche) in retouches {
        let mut copie = v.clone();
        retouche(&mut copie);
        let r = RapportConformite::depuis_json(&serde_json::to_string(&copie)?);
        assert!(r.is_err(), "{nom}");
    }
    // Contrôles dans le désordre ou en double : refusés à la construction.
    let mut desordre = tous_reussis();
    desordre.reverse();
    assert!(
        rapport_synth(
            "p",
            &empreinte,
            NatureCible::ImageConstructeur,
            desordre,
            false
        )
        .is_err()
    );
    let mut double = tous_reussis();
    double.push(resultat(ControleKit::Kit01, Verdict::Reussi));
    assert!(
        rapport_synth(
            "p",
            &empreinte,
            NatureCible::ImageConstructeur,
            double,
            false
        )
        .is_err()
    );
    assert!(RapportConformite::depuis_json("pas du json").is_err());

    // Markdown : titre, les 14 contrôles.
    let md = rapport.vers_markdown();
    assert!(md.contains("Rapport de conformité"));
    for c in ControleKit::tous() {
        assert!(md.contains(&c.code()), "{}", c.code());
    }

    // Empreinte proposée : stable à l'horodatage et aux durées près, sensible aux verdicts.
    let mut autre_entree = entree(
        "p",
        &empreinte,
        NatureCible::ImageConstructeur,
        avec_verdict(tous_reussis(), ControleKit::Kit05, Verdict::Echoue),
        false,
    );
    autre_entree.horodatage = "2027-01-01T00:00:00Z".to_string();
    for c in &mut autre_entree.controles {
        c.duree_ms = 999;
    }
    autre_entree.mesures = MesuresInformatives {
        lecture_complete_ms: Some(12345),
    };
    let autre = RapportConformite::construire(autre_entree)?;
    assert!(est_sha256(&rapport.empreinte_proposee()?));
    assert_eq!(rapport.empreinte_proposee()?, autre.empreinte_proposee()?);
    let reussi = rapport_synth(
        "p",
        &empreinte,
        NatureCible::ImageConstructeur,
        tous_reussis(),
        false,
    )?;
    assert_ne!(rapport.empreinte_proposee()?, reussi.empreinte_proposee()?);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[test]
fn r05_registre_regles_de_niveau() -> Res {
    let e = "a".repeat(64);
    let autre = "5".repeat(64);
    let image_ok = |nom: &str, empreinte: &str| {
        rapport_synth(
            nom,
            empreinte,
            NatureCible::ImageConstructeur,
            tous_reussis(),
            false,
        )
    };

    // Audit partiel : n'écrit rien (registre absent : il reste absent ; présent : octets identiques).
    let dossier = Dossier::nouveau()?;
    let partiel_liste: Vec<ResultatControle> = tous_reussis().into_iter().take(5).collect();
    let partiel = rapport_synth("p", &e, NatureCible::ImageConstructeur, partiel_liste, true)?;
    assert!(partiel.partiel());
    assert_eq!(partiel.niveau_attribue(), None);
    let absent = dossier.chemin().join("absent.yaml");
    mettre_a_jour_registre(&absent, &partiel)?;
    assert!(!absent.exists());
    let present = dossier.chemin().join("present.yaml");
    std::fs::write(
        &present,
        registre_yaml(&[entree_registre("p", "simulateur", &e, false)]),
    )?;
    let avant = std::fs::read(&present)?;
    mettre_a_jour_registre(&present, &partiel)?;
    assert_eq!(std::fs::read(&present)?, avant);

    // Simulateur du testkit : ne baisse jamais un niveau existant, même en cas d'échec ; crée
    // `communautaire`.
    let sim_echec = rapport_synth(
        "p",
        &autre,
        NatureCible::SimulateurTestkit,
        avec_verdict(tous_reussis(), ControleKit::Kit05, Verdict::Echoue),
        false,
    )?;
    assert_eq!(sim_echec.code_sortie(), 1);
    let signe = dossier.chemin().join("signe.yaml");
    std::fs::write(
        &signe,
        registre_yaml(&[entree_registre("p", "certifie", &e, true)]),
    )?;
    let avant = lire_registre(&signe)?;
    mettre_a_jour_registre(&signe, &sim_echec)?;
    assert_eq!(
        lire_registre(&signe)?["profils"]["p"],
        avant["profils"]["p"]
    );
    let neuf = dossier.chemin().join("neuf.yaml");
    mettre_a_jour_registre(&neuf, &sim_echec)?;
    assert_eq!(
        lire_registre(&neuf)?["profils"]["p"]["niveau"],
        json!("communautaire")
    );

    // Image : un échec obligatoire abaisse à `communautaire` et retire la signature.
    let image_echec = rapport_synth(
        "p",
        &e,
        NatureCible::ImageConstructeur,
        avec_verdict(tous_reussis(), ControleKit::Kit05, Verdict::Echoue),
        false,
    )?;
    let abaisse = dossier.chemin().join("abaisse.yaml");
    std::fs::write(
        &abaisse,
        registre_yaml(&[entree_registre("p", "certifie", &e, true)]),
    )?;
    mettre_a_jour_registre(&abaisse, &image_echec)?;
    let p = lire_registre(&abaisse)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("communautaire"));
    assert!(p.get("signature_humaine").is_none_or(Value::is_null));

    // Image qui réussit : un `certifie` de même empreinte reste avec sa signature ; autre
    // empreinte : signature retirée.
    let garde = dossier.chemin().join("garde.yaml");
    std::fs::write(
        &garde,
        registre_yaml(&[entree_registre("p", "certifie", &e, true)]),
    )?;
    mettre_a_jour_registre(&garde, &image_ok("p", &e)?)?;
    let p = lire_registre(&garde)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("certifie"));
    assert_eq!(p["signature_humaine"]["signataire"], json!("Camille Test"));
    let change = dossier.chemin().join("change.yaml");
    std::fs::write(
        &change,
        registre_yaml(&[entree_registre("p", "certifie", &e, true)]),
    )?;
    mettre_a_jour_registre(&change, &image_ok("p", &autre)?)?;
    let p = lire_registre(&change)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("simulateur"));
    assert_eq!(p["empreinte_profil"], json!(autre));
    assert!(p.get("signature_humaine").is_none_or(Value::is_null));

    // Matériel réel qui réussit, sans signature : le niveau inscrit ne change pas, une proposition
    // est écrite.
    let materiel = rapport_synth("p", &e, NatureCible::MaterielReel, tous_reussis(), false)?;
    assert_eq!(materiel.niveau_attribue(), None);
    let propose = dossier.chemin().join("propose.yaml");
    std::fs::write(
        &propose,
        registre_yaml(&[entree_registre("p", "simulateur", &e, false)]),
    )?;
    mettre_a_jour_registre(&propose, &materiel)?;
    let p = lire_registre(&propose)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("simulateur"));
    assert_eq!(p["proposition"]["niveau"], json!("certifie"));
    assert_eq!(p["proposition"]["en_attente_signature"], json!(true));
    // Matériel réel qui échoue : abaissé à `communautaire`.
    let materiel_echec = rapport_synth(
        "p",
        &e,
        NatureCible::MaterielReel,
        avec_verdict(tous_reussis(), ControleKit::Kit07, Verdict::Echoue),
        false,
    )?;
    mettre_a_jour_registre(&propose, &materiel_echec)?;
    let p = lire_registre(&propose)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("communautaire"));

    // Version de format inconnue, ou YAML illisible : erreur, fichier inchangé.
    for (nom, contenu) in [
        ("version", "version_format: 99\nprofils: {}\n"),
        ("yaml", "profils: [pas fermé\n"),
    ] {
        let f = dossier.chemin().join(format!("{nom}.yaml"));
        std::fs::write(&f, contenu)?;
        let r = mettre_a_jour_registre(&f, &image_ok("p", &e)?);
        assert!(matches!(r, Err(ErreurTestkit::Registre { .. })), "{nom}");
        assert_eq!(std::fs::read_to_string(&f)?, contenu, "{nom}");
    }
    Ok(())
}
