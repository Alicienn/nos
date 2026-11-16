//! Scénarios verrouillés pour la migration de configurations entre deux schémas YANG.

use std::error::Error;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_store::erreurs::ErreurStockage;
use nos_store::historique::FiltreJournal;
use nos_store::migration::{
    EtatMigration, GenreChangement, GenreProbleme, Migration, OptionsMigration, PlanMigration,
    PorteeMigration, Renommage,
};
use nos_store::moteur::{
    ChangementEquipement, EcritureRepliquee, Horodatage, IdEquipement, Magasin, NouveauCommit,
    NumeroCommit, PasserelleEcriture,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

type Resultat<T> = Result<T, Box<dyn Error>>;

#[derive(Debug)]
struct PasserelleTest {
    magasin: Arc<Magasin>,
    prochain_commit: AtomicU64,
    propositions: Mutex<Vec<EcritureRepliquee>>,
    echouer: AtomicBool,
    conflit: AtomicBool,
}

impl PasserelleTest {
    fn nouvelle(magasin: Arc<Magasin>) -> Resultat<PasserelleTest> {
        let prochain = magasin
            .dernier_commit()?
            .map_or(1, |numero| numero.0.saturating_add(1));
        Ok(PasserelleTest {
            magasin,
            prochain_commit: AtomicU64::new(prochain),
            propositions: Mutex::new(Vec::new()),
            echouer: AtomicBool::new(false),
            conflit: AtomicBool::new(false),
        })
    }
}

impl PasserelleEcriture for PasserelleTest {
    fn proposer(&self, ecriture: EcritureRepliquee) -> Result<NumeroCommit, ErreurStockage> {
        let mut propositions = self
            .propositions
            .lock()
            .map_err(|_| ErreurStockage::Moteur {
                message: "verrou de passerelle empoisonné".to_owned(),
            })?;
        propositions.push(ecriture.clone());
        if self.conflit.swap(false, Ordering::SeqCst)
            && let Some(ChangementEquipement::Config {
                equipement, base, ..
            }) = ecriture
                .commit
                .changements
                .iter()
                .find(|changement| matches!(changement, ChangementEquipement::Config { .. }))
        {
            return Err(ErreurStockage::BaseObsolete {
                equipement: equipement.clone(),
                attendue: *base,
                actuelle: base.map(|version| version.suivant()),
            });
        }
        if self.echouer.load(Ordering::SeqCst) {
            return Err(ErreurStockage::EspaceInsuffisant {
                message: "panne injectée par le test".to_owned(),
            });
        }
        let numero = NumeroCommit(self.prochain_commit.load(Ordering::SeqCst));
        self.magasin.appliquer_entree_repliquee(numero, &ecriture)?;
        self.prochain_commit.fetch_add(1, Ordering::SeqCst);
        Ok(numero)
    }
}

const MODULE_V1: &str = r#"
module ex-mig {
  yang-version 1.1;
  namespace "urn:nos:test:ex-mig";
  prefix em;
  container conf {
    list interface {
      key "name";
      leaf name { type string; }
      leaf mtu { type uint16; default 1500; }
      leaf vitesse { type int8; }
      leaf mode { type enumeration { enum auto; enum fixe; } }
      leaf desc { type string; }
      container ancien { leaf x { type string; } }
    }
  }
}
"#;

// Correction de l'orchestrateur (WP826) : le schéma cible porte une révision, sinon son empreinte
// (nom + révision des modules) est celle de MODULE_V1.
fn module_v2(variant: char) -> String {
    let mtu_type = if variant == 'E' { "uint8" } else { "uint16" };
    let mtu_default = match variant {
        'G' => "9000",
        'E' => "100",
        _ => "1500",
    };
    let speed_type = if variant == 'D' { "int16" } else { "int8" };
    let extra_enum = if variant == 'D' { "enum rapide;" } else { "" };
    let addition = if variant == 'A' {
        "leaf qos { type string; default \"be\"; }"
    } else if variant == 'B' {
        "leaf obligatoire { type string; mandatory true; }"
    } else {
        ""
    };
    let desc = if variant == 'C' || variant == 'F' {
        ""
    } else {
        "leaf desc { type string; }"
    };
    let description = if variant == 'F' {
        "leaf description { type string; }"
    } else {
        ""
    };
    let ancien = if variant == 'C' {
        ""
    } else {
        "container ancien { leaf x { type string; } }"
    };
    format!(
        r#"
module ex-mig {{
  yang-version 1.1; namespace "urn:nos:test:ex-mig"; prefix em;
  revision 2026-11-16;
  container conf {{ list interface {{ key "name";
    leaf name {{ type string; }}
    leaf mtu {{ type {mtu_type}; default {mtu_default}; }}
    leaf vitesse {{ type {speed_type}; }}
    leaf mode {{ type enumeration {{ enum auto; enum fixe; {extra_enum} }} }}
    {desc} {description} {ancien} {addition}
  }} }}
}}
"#
    )
}

fn contexte(texte: &str) -> Resultat<Arc<ContexteYang>> {
    let constructeur =
        ConstructeurContexte::nouveau().ajouter_module_texte(texte, FormatSource::Yang)?;
    Ok(Arc::new(constructeur.compiler()?))
}

fn v1() -> Resultat<Arc<ContexteYang>> {
    contexte(MODULE_V1)
}
fn v2(variant: char) -> Resultat<Arc<ContexteYang>> {
    contexte(&module_v2(variant))
}

fn id(n: usize) -> Resultat<IdEquipement> {
    Ok(IdEquipement::nouveau(&format!("e{n:06}"))?)
}

fn chemin(texte: &str) -> Resultat<CheminDonnees> {
    Ok(CheminDonnees::analyser(texte)?)
}

fn arbre(ctx: Arc<ContexteYang>, n: usize, mtu: u16, vitesse: i16) -> Resultat<ArbreDonnees> {
    arbre_avec_mtu(ctx, n, Some(mtu), vitesse)
}

fn arbre_avec_mtu(
    ctx: Arc<ContexteYang>,
    n: usize,
    mtu: Option<u16>,
    vitesse: i16,
) -> Resultat<ArbreDonnees> {
    arbre_avec_interfaces(ctx, n, mtu, vitesse, 3)
}

fn arbre_avec_interfaces(
    ctx: Arc<ContexteYang>,
    n: usize,
    mtu: Option<u16>,
    vitesse: i16,
    interfaces: usize,
) -> Resultat<ArbreDonnees> {
    let mut arbre = ArbreDonnees::nouveau(ctx);
    for i in 0..interfaces {
        let base = format!("/ex-mig:conf/interface[name='if{i}']");
        arbre.definir_texte(&chemin(&format!("{base}/name"))?, &format!("if{i}"))?;
        if let Some(mtu) = mtu {
            arbre.definir_texte(&chemin(&format!("{base}/mtu"))?, &mtu.to_string())?;
        }
        arbre.definir_texte(&chemin(&format!("{base}/vitesse"))?, &vitesse.to_string())?;
        arbre.definir_texte(&chemin(&format!("{base}/mode"))?, "auto")?;
        arbre.definir_texte(&chemin(&format!("{base}/desc"))?, &format!("port-{n}-{i}"))?;
        arbre.definir_texte(&chemin(&format!("{base}/ancien/x"))?, "legacy")?;
    }
    Ok(arbre)
}

fn texte_feuille(arbre: &ArbreDonnees, chemin_cible: &str) -> Option<String> {
    arbre
        .parcourir()
        .find(|(chemin, _)| chemin.to_string() == chemin_cible)
        .and_then(|(_, vue)| vue.valeur().map(|valeur| valeur.canonique()))
}

fn commit(changements: Vec<ChangementEquipement>, numero: u64) -> NouveauCommit {
    NouveauCommit {
        auteur: "tests-migration".to_owned(),
        message: format!("configuration {numero}"),
        horodatage: Horodatage(1_800_000_000_000 + numero),
        changements,
    }
}

fn equipements(
    magasin: &Magasin,
    ctx: &Arc<ContexteYang>,
    n: usize,
    mtu: u16,
    vitesse: i16,
) -> Resultat<Vec<IdEquipement>> {
    let ids = (0..n).map(id).collect::<Result<Vec<_>, _>>()?;
    for lot in ids.chunks(100) {
        let mut changements = Vec::new();
        for (position, equipement) in lot.iter().enumerate() {
            let config = arbre(Arc::clone(ctx), position, mtu, vitesse)?;
            let vide = ArbreDonnees::nouveau(Arc::clone(ctx));
            changements.push(ChangementEquipement::Fiche {
                equipement: equipement.clone(),
                fiche: Some(b"inventaire-test".to_vec()),
            });
            changements.push(ChangementEquipement::Config {
                equipement: equipement.clone(),
                base: None,
                difference: diff(&vide, &config)?,
            });
        }
        magasin.valider_commit(commit(changements, lot[0].to_string().len() as u64))?;
    }
    Ok(ids)
}

fn plan(
    ancien: &Arc<ContexteYang>,
    nouveau: &Arc<ContexteYang>,
    ids: Vec<IdEquipement>,
    renommages: Vec<Renommage>,
) -> Result<PlanMigration, ErreurStockage> {
    PlanMigration::nouveau(
        ancien.empreinte(),
        nouveau.empreinte(),
        PorteeMigration::Equipements(ids),
        renommages,
    )
}

fn migration(
    magasin: Arc<Magasin>,
    ancien: Arc<ContexteYang>,
    nouveau: Arc<ContexteYang>,
    ids: Vec<IdEquipement>,
    renommages: Vec<Renommage>,
) -> Result<Migration, ErreurStockage> {
    Migration::preparer(
        magasin,
        Arc::clone(&ancien),
        Arc::clone(&nouveau),
        plan(&ancien, &nouveau, ids, renommages)?,
    )
}

fn finir(m: &Migration) -> Resultat<()> {
    m.lancer(OptionsMigration::default())?;
    loop {
        match m.executer_lot()? {
            EtatMigration::Terminee => return Ok(()),
            EtatMigration::EnCours { .. } => {}
            autre => return Err(format!("état inattendu: {autre:?}").into()),
        }
    }
}

fn nombre_commits(m: &Magasin) -> Resultat<usize> {
    Ok(m.journal(&FiltreJournal::default())?.len())
}

#[test]
fn mig_ajout_feuille_avec_defaut_compatible() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-01
    // exigence: NSO-PKG-SCHEMA-02
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = equipements(&magasin, &a, 5, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a, b.clone(), ids.clone(), vec![])?;
    assert!(m.rapport().compatible);
    finir(&m)?;
    let config = magasin
        .lire_config(&ids[0], &b)?
        .ok_or("configuration absente")?;
    assert_eq!(
        texte_feuille(&config.arbre, "/ex-mig:conf/interface[name='if0']/qos").as_deref(),
        Some("be")
    );
    assert_eq!(
        texte_feuille(&config.arbre, "/ex-mig:conf/interface[name='if0']/desc").as_deref(),
        Some("port-0-0")
    );
    Ok(())
}

#[test]
fn mig_ajout_obligatoire_sans_defaut_incompatible_avant_tout_changement() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-02
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('B')?;
    let ids = equipements(&magasin, &a, 5, 1500, 100)?;
    let avant = nombre_commits(&magasin)?;
    let m = migration(Arc::clone(&magasin), a, b.clone(), ids.clone(), vec![])?;
    assert!(!m.rapport().compatible);
    assert!(matches!(
        m.lancer(OptionsMigration::default()),
        Err(ErreurStockage::MigrationIncompatible { .. })
    ));
    assert_eq!(nombre_commits(&magasin)?, avant);
    Ok(())
}

#[test]
fn mig_suppression_retire_et_liste_les_donnees() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-02
    // exigence: BRIEF-SIG-3
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('C')?;
    let ids = equipements(&magasin, &a, 1, 1500, 100)?;
    let m = migration(
        Arc::clone(&magasin),
        Arc::clone(&a),
        Arc::clone(&b),
        ids.clone(),
        vec![],
    )?;
    assert!(
        m.rapport()
            .changements
            .iter()
            .any(|c| matches!(c.genre, GenreChangement::Suppression))
    );
    assert!(m.rapport().noeuds_retires >= 2);
    finir(&m)?;
    let config = magasin
        .lire_config(&ids[0], &b)?
        .ok_or("configuration absente")?;
    assert!(texte_feuille(&config.arbre, "/ex-mig:conf/interface[name='if0']/desc").is_none());
    assert!(texte_feuille(&config.arbre, "/ex-mig:conf/interface[name='if0']/ancien/x").is_none());
    Ok(())
}

#[test]
fn mig_elargissement_de_type_sans_perte() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-03
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = equipements(&magasin, &a, 2, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a, b.clone(), ids.clone(), vec![])?;
    assert!(m.rapport().changements.iter().any(|c| matches!(&c.genre, GenreChangement::ConversionType { de, vers } if de == "int8" && vers == "int16")));
    finir(&m)?;
    let config = magasin
        .lire_config(&ids[0], &b)?
        .ok_or("configuration absente")?;
    assert_eq!(
        texte_feuille(&config.arbre, "/ex-mig:conf/interface[name='if0']/vitesse").as_deref(),
        Some("100")
    );
    Ok(())
}

#[test]
fn mig_restriction_de_type_valeurs_fautives_listees() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-03
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('E')?;
    let ids = equipements(&magasin, &a, 4, 1500, 100)?;
    let avant = nombre_commits(&magasin)?;
    let m = migration(Arc::clone(&magasin), a, b.clone(), ids.clone(), vec![])?;
    assert!(!m.rapport().compatible);
    assert_eq!(
        m.rapport()
            .problemes
            .iter()
            .filter(
                |p| matches!(&p.genre, GenreProbleme::ValeurHorsType { valeur } if valeur == "1500")
            )
            .count(),
        12
    );
    assert_eq!(nombre_commits(&magasin)?, avant);
    Ok(())
}

#[test]
fn mig_renommage_declare_deplace_les_donnees() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-01
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('F')?;
    let ids = equipements(&magasin, &a, 1, 1500, 100)?;
    let renommages = vec![Renommage {
        de: chemin("/ex-mig:conf/interface/desc")?,
        vers: chemin("/ex-mig:conf/interface/description")?,
    }];
    let m = migration(Arc::clone(&magasin), a, b.clone(), ids.clone(), renommages)?;
    assert!(m.rapport().compatible);
    finir(&m)?;
    let config = magasin
        .lire_config(&ids[0], &b)?
        .ok_or("configuration absente")?;
    assert_eq!(
        texte_feuille(
            &config.arbre,
            "/ex-mig:conf/interface[name='if0']/description"
        )
        .as_deref(),
        Some("port-0-0")
    );
    Ok(())
}

#[test]
fn mig_defaut_ancien_devient_nouveau_defaut() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-07
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('G')?;
    let ids = vec![id(0)?, id(1)?];
    for (index, equipement) in ids.iter().enumerate() {
        let config = arbre_avec_interfaces(
            Arc::clone(&a),
            index,
            if index == 0 { None } else { Some(1400) },
            100,
            3,
        )?;
        let vide = ArbreDonnees::nouveau(Arc::clone(&a));
        magasin.valider_commit(commit(
            vec![
                ChangementEquipement::Fiche {
                    equipement: equipement.clone(),
                    fiche: Some(b"fiche".to_vec()),
                },
                ChangementEquipement::Config {
                    equipement: equipement.clone(),
                    base: None,
                    difference: diff(&vide, &config)?,
                },
            ],
            index as u64 + 1,
        ))?;
    }
    let m = migration(Arc::clone(&magasin), a, b.clone(), ids.clone(), vec![])?;
    assert!(m.rapport().compatible);
    finir(&m)?;
    let convertie = magasin
        .lire_config(&ids[0], &b)?
        .ok_or("configuration absente")?;
    let explicite = magasin
        .lire_config(&ids[1], &b)?
        .ok_or("configuration absente")?;
    assert_eq!(
        texte_feuille(&convertie.arbre, "/ex-mig:conf/interface[name='if0']/mtu").as_deref(),
        Some("9000")
    );
    assert_eq!(
        texte_feuille(&explicite.arbre, "/ex-mig:conf/interface[name='if0']/mtu").as_deref(),
        Some("1400")
    );
    finir(&m)?;
    let convertie = magasin
        .lire_config(&ids[0], &b)?
        .ok_or("configuration absente")?;
    let explicite = magasin
        .lire_config(&ids[1], &b)?
        .ok_or("configuration absente")?;
    assert_eq!(
        texte_feuille(&convertie.arbre, "/ex-mig:conf/interface[name='if0']/mtu").as_deref(),
        Some("9000")
    );
    assert_eq!(
        texte_feuille(&explicite.arbre, "/ex-mig:conf/interface[name='if0']/mtu").as_deref(),
        Some("1400")
    );
    Ok(())
}

#[test]
fn mig_preparer_ne_modifie_rien() -> Resultat<()> {
    // exigence: NSO-PKG-CHARGEMENT-05
    // exigence: BRIEF-TRACE-1
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let ids = equipements(&magasin, &a, 2, 1500, 100)?;
    let avant = nombre_commits(&magasin)?;
    let _m = migration(Arc::clone(&magasin), a.clone(), v2('A')?, ids, vec![])?;
    assert_eq!(nombre_commits(&magasin)?, avant);
    assert!(magasin.lire_aux("migration", "etat")?.is_none());
    drop(magasin.ecriture()?);
    Ok(())
}

#[test]
fn mig_lancer_refuse_si_incompatible() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-02
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let ids = equipements(&magasin, &a, 5, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a, v2('B')?, ids, vec![])?;
    assert!(
        matches!(m.lancer(OptionsMigration::default()), Err(ErreurStockage::MigrationIncompatible { problemes }) if problemes.len() == 5)
    );
    assert_eq!(m.etat()?, EtatMigration::Preparee);
    Ok(())
}

#[test]
fn mig_un_lot_est_un_commit_avec_son_etat() -> Resultat<()> {
    // exigence: BRIEF-TECH-8
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = equipements(&magasin, &a, 120, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a, b, ids, vec![])?;
    m.lancer(OptionsMigration::default())?;
    let avant = nombre_commits(&magasin)?;
    assert!(matches!(
        m.executer_lot()?,
        EtatMigration::EnCours { lots_faits: 1, .. }
    ));
    assert_eq!(nombre_commits(&magasin)?, avant + 1);
    assert!(matches!(
        m.executer_lot()?,
        EtatMigration::EnCours { lots_faits: 2, .. }
    ));
    assert_eq!(nombre_commits(&magasin)?, avant + 2);
    assert_eq!(m.executer_lot()?, EtatMigration::Terminee);
    assert_eq!(nombre_commits(&magasin)?, avant + 3);
    Ok(())
}

#[test]
fn mig_lectures_pendant_la_migration_jamais_melangees() -> Resultat<()> {
    // exigence: BRIEF-PERF-7
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = equipements(&magasin, &a, 120, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a.clone(), b, ids.clone(), vec![])?;
    m.lancer(OptionsMigration::default())?;
    let _ = m.executer_lot()?;
    for equipement in &ids {
        assert!(m.lire_config_pendant(equipement)?.is_some());
    }
    assert!(matches!(
        magasin.lire_config(&ids[0], &a),
        Err(ErreurStockage::SchemaIncompatible { .. })
    ));
    Ok(())
}

#[test]
fn mig_schema_de_selon_l_avancement() -> Resultat<()> {
    // exigence: BRIEF-PERF-7
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = equipements(&magasin, &a, 60, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a.clone(), b, ids.clone(), vec![])?;
    m.lancer(OptionsMigration::default())?;
    let _ = m.executer_lot()?;
    assert_ne!(m.schema_de(&ids[0])?, a.empreinte());
    assert_eq!(m.schema_de(&ids[59])?, a.empreinte());
    Ok(())
}

#[test]
fn mig_ecriture_concurrente_conflit_de_base_rejoue() -> Resultat<()> {
    // exigence: BRIEF-PERF-7
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = equipements(&magasin, &a, 2, 1500, 100)?;
    let passerelle = Arc::new(PasserelleTest::nouvelle(Arc::clone(&magasin))?);
    magasin.brancher_replication(passerelle.clone())?;
    let m = migration(
        Arc::clone(&magasin),
        a.clone(),
        b.clone(),
        ids.clone(),
        vec![],
    )?;
    m.lancer(OptionsMigration::default())?;
    passerelle
        .propositions
        .lock()
        .map_err(|_| "verrou de propositions empoisonné")?
        .clear();
    passerelle.conflit.store(true, Ordering::SeqCst);
    assert_eq!(m.executer_lot()?, EtatMigration::Terminee);
    let propositions = passerelle
        .propositions
        .lock()
        .map_err(|_| "verrou de propositions empoisonné")?;
    assert_eq!(propositions.len(), 2);
    let config = m
        .lire_config_pendant(&ids[0])?
        .ok_or("configuration migrée absente")?;
    assert_eq!(
        texte_feuille(&config, "/ex-mig:conf/interface[name='if0']/desc").as_deref(),
        Some("port-0-0")
    );
    Ok(())
}

#[test]
fn mig_arret_brutal_a_mi_migration_reprise() -> Resultat<()> {
    // exigence: BRIEF-TEST-6
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = equipements(&magasin, &a, 120, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a.clone(), b.clone(), ids, vec![])?;
    m.lancer(OptionsMigration::default())?;
    let _ = m.executer_lot()?;
    let _ = m.executer_lot()?;
    drop(m);
    let reprise = Migration::reprendre(Arc::clone(&magasin), a, b)?;
    assert!(matches!(
        reprise.etat()?,
        EtatMigration::EnCours { lots_faits: 2, .. }
    ));
    finir(&reprise)?;
    assert_eq!(reprise.etat()?, EtatMigration::Terminee);
    Ok(())
}

#[test]
fn mig_arret_brutal_puis_annulation() -> Resultat<()> {
    // exigence: BRIEF-TEST-6
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = equipements(&magasin, &a, 60, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a, b, ids, vec![])?;
    m.lancer(OptionsMigration::default())?;
    let _ = m.executer_lot()?;
    let _ = m.executer_lot()?;
    assert!(m.annuler().is_ok());
    Ok(())
}

#[test]
fn mig_annuler_reconvertit_les_equipements_migres() -> Resultat<()> {
    // exigence: BRIEF-PERF-7
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = equipements(&magasin, &a, 60, 1500, 100)?;
    let original = magasin
        .lire_config(&ids[0], &a)?
        .ok_or("configuration ancienne absente")?
        .arbre;
    let m = migration(Arc::clone(&magasin), a.clone(), b, ids.clone(), vec![])?;
    m.lancer(OptionsMigration::default())?;
    let _ = m.executer_lot()?;
    m.annuler()?;
    assert_eq!(m.etat()?, EtatMigration::Annulee);
    let reconvertie = magasin
        .lire_config(&ids[0], &a)?
        .ok_or("configuration reconvertie absente")?;
    assert_eq!(reconvertie.arbre, original);
    Ok(())
}

#[test]
fn mig_annuler_impossible_valeurs_trop_larges() -> Resultat<()> {
    // exigence: BRIEF-PERF-7
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('D')?;
    let ids = equipements(&magasin, &a, 1, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a, b.clone(), ids.clone(), vec![])?;
    finir(&m)?;
    let actuelle = magasin
        .lire_config(&ids[0], &b)?
        .ok_or("configuration absente")?;
    let mut trop_large = actuelle.arbre.clone();
    trop_large.definir_texte(
        &chemin("/ex-mig:conf/interface[name='if0']/vitesse")?,
        "300",
    )?;
    magasin.valider_commit(commit(
        vec![ChangementEquipement::Config {
            equipement: ids[0].clone(),
            base: Some(actuelle.version),
            difference: diff(&actuelle.arbre, &trop_large)?,
        }],
        2,
    ))?;
    let avant_annulation = nombre_commits(&magasin)?;
    assert!(matches!(
        m.annuler(),
        Err(ErreurStockage::MigrationIncompatible { .. })
    ));
    assert_eq!(nombre_commits(&magasin)?, avant_annulation);
    Ok(())
}

#[test]
fn mig_deux_migrations_en_meme_temps_refusees() -> Resultat<()> {
    // exigence: BRIEF-PERF-7
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = equipements(&magasin, &a, 60, 1500, 100)?;
    let m = migration(
        Arc::clone(&magasin),
        a.clone(),
        b.clone(),
        ids.clone(),
        vec![],
    )?;
    m.lancer(OptionsMigration::default())?;
    let seconde = migration(Arc::clone(&magasin), a, b, ids, vec![])?;
    assert!(matches!(
        seconde.lancer(OptionsMigration::default()),
        Err(ErreurStockage::MigrationEnCours)
    ));
    Ok(())
}

#[test]
fn mig_reprendre_sans_migration_inconnue() -> Resultat<()> {
    // exigence: BRIEF-TEST-6
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    assert!(matches!(
        Migration::reprendre(magasin, a, b),
        Err(ErreurStockage::MigrationInconnue)
    ));
    Ok(())
}

#[test]
fn mig_historique_ancien_reste_lisible_avec_l_ancien_schema() -> Resultat<()> {
    // exigence: BRIEF-SIG-3
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let ids = equipements(&magasin, &a, 1, 1500, 100)?;
    let ancien_commit: NumeroCommit = magasin.dernier_commit()?.ok_or("commit absent")?;
    let m = migration(
        Arc::clone(&magasin),
        a.clone(),
        v2('C')?,
        ids.clone(),
        vec![],
    )?;
    finir(&m)?;
    assert!(magasin.lire_version(&ids[0], ancien_commit, &a)?.is_some());
    Ok(())
}

#[test]
fn mig_echec_d_ecriture_pendant_un_lot_etat_intact() -> Resultat<()> {
    // exigence: BRIEF-TEST-6
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    // Correction de l'orchestrateur (WP826) : 120 équipements, pour que le deuxième lot de 50 soit un lot du milieu.
    let ids = equipements(&magasin, &a, 120, 1500, 100)?;
    let passerelle = Arc::new(PasserelleTest::nouvelle(Arc::clone(&magasin))?);
    magasin.brancher_replication(passerelle.clone())?;
    let m = migration(Arc::clone(&magasin), a, b, ids, vec![])?;
    m.lancer(OptionsMigration::default())?;
    assert!(matches!(
        m.executer_lot()?,
        EtatMigration::EnCours { lots_faits: 1, .. }
    ));
    let etat = m.etat()?;
    passerelle.echouer.store(true, Ordering::SeqCst);
    assert!(matches!(
        m.executer_lot(),
        Err(ErreurStockage::EspaceInsuffisant { .. })
    ));
    assert_eq!(m.etat()?, etat);
    passerelle.echouer.store(false, Ordering::SeqCst);
    assert!(matches!(
        m.executer_lot()?,
        EtatMigration::EnCours { lots_faits: 2, .. }
    ));
    Ok(())
}

#[test]
fn mig_en_mode_replique_chaque_lot_passe_par_la_passerelle() -> Resultat<()> {
    // exigence: BRIEF-TECH-8
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = equipements(&magasin, &a, 1, 1500, 100)?;
    let passerelle = Arc::new(PasserelleTest::nouvelle(Arc::clone(&magasin))?);
    magasin.brancher_replication(passerelle.clone())?;
    let m = migration(Arc::clone(&magasin), a, b, ids, vec![])?;
    m.lancer(OptionsMigration::default())?;
    passerelle
        .propositions
        .lock()
        .map_err(|_| "verrou de propositions empoisonné")?
        .clear();
    let _ = m.executer_lot()?;
    let propositions = passerelle
        .propositions
        .lock()
        .map_err(|_| "verrou de propositions empoisonné")?;
    assert_eq!(m.rapport().equipements_concernes, 1);
    assert_eq!(propositions.len(), 1);
    assert!(!propositions[0].commit.changements.is_empty());
    assert!(
        propositions[0]
            .auxiliaires
            .iter()
            .any(|operation| operation.espace == "migration" && operation.cle == "etat")
    );
    Ok(())
}

#[test]
fn mig_memes_octets_sur_deux_magasins() -> Resultat<()> {
    // exigence: BRIEF-TECH-8
    let gauche = Arc::new(Magasin::en_memoire()?);
    let droite = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let ids_g = equipements(&gauche, &a, 1, 1500, 100)?;
    let ids_d = equipements(&droite, &a, 1, 1500, 100)?;
    let b_g = v2('A')?;
    let b_d = v2('A')?;
    let m_g = migration(
        Arc::clone(&gauche),
        a.clone(),
        b_g.clone(),
        ids_g.clone(),
        vec![],
    )?;
    let m_d = migration(Arc::clone(&droite), a, b_d.clone(), ids_d.clone(), vec![])?;
    assert_eq!(m_g.rapport().compatible, m_d.rapport().compatible);
    finir(&m_g)?;
    finir(&m_d)?;
    assert_eq!(
        gauche.journal(&FiltreJournal::default())?,
        droite.journal(&FiltreJournal::default())?
    );
    let config_g = gauche
        .lire_config(&ids_g[0], &b_g)?
        .ok_or("configuration absente")?;
    let config_d = droite
        .lire_config(&ids_d[0], &b_d)?
        .ok_or("configuration absente")?;
    assert_eq!(config_g.arbre, config_d.arbre);
    Ok(())
}

#[test]
fn mig_equipement_sans_config_ignore() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-01
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let id = id(1)?;
    magasin.valider_commit(commit(
        vec![ChangementEquipement::Fiche {
            equipement: id.clone(),
            fiche: Some(b"fiche".to_vec()),
        }],
        1,
    ))?;
    let m = migration(Arc::clone(&magasin), a, v2('A')?, vec![id], vec![])?;
    assert_eq!(m.rapport().equipements_concernes, 0);
    Ok(())
}

#[test]
fn mig_portee_vide_termine_aussitot() -> Resultat<()> {
    // exigence: NSO-PKG-SCHEMA-01
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let m = migration(Arc::clone(&magasin), a, v2('A')?, vec![], vec![])?;
    m.lancer(OptionsMigration::default())?;
    assert_eq!(m.executer_lot()?, EtatMigration::Terminee);
    Ok(())
}

#[test]
fn mig_mille_equipements_lots_de_cinquante_sous_la_seconde() -> Resultat<()> {
    // exigence: BRIEF-PERF-7
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = equipements(&magasin, &a, 1000, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a, b, ids, vec![])?;
    m.lancer(OptionsMigration::default())?;
    let mut lots = 0;
    loop {
        let debut = std::time::Instant::now();
        let etat = m.executer_lot()?;
        assert!(debut.elapsed() < Duration::from_secs(1));
        lots += 1;
        if etat == EtatMigration::Terminee {
            break;
        }
        assert!(matches!(etat, EtatMigration::EnCours { .. }));
    }
    assert_eq!(lots, 20);
    Ok(())
}

#[test]
fn mig_lectures_et_ecritures_pendant_migration_aucune_coupure() -> Resultat<()> {
    // exigence: BRIEF-PERF-7
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = equipements(&magasin, &a, 400, 1500, 100)?;
    let m = migration(Arc::clone(&magasin), a.clone(), b, ids.clone(), vec![])?;
    m.lancer(OptionsMigration::default())?;
    for lot in 0..8 {
        if lot == 7 {
            for (offset, equipement) in ids[398..400].iter().enumerate() {
                let actuelle = magasin
                    .lire_config(equipement, &a)?
                    .ok_or("configuration ancienne absente")?;
                let mut modifiee = actuelle.arbre.clone();
                modifiee.definir_texte(
                    &chemin("/ex-mig:conf/interface[name='if0']/desc")?,
                    &format!("ecriture-{offset}"),
                )?;
                let numero = magasin.valider_commit(commit(
                    vec![ChangementEquipement::Config {
                        equipement: equipement.clone(),
                        base: Some(actuelle.version),
                        difference: diff(&actuelle.arbre, &modifiee)?,
                    }],
                    20 + offset as u64,
                ))?;
                assert_ne!(numero, actuelle.version);
            }
        }
        assert!(matches!(
            m.executer_lot()?,
            EtatMigration::EnCours { .. } | EtatMigration::Terminee
        ));
        for equipement in &ids {
            assert!(m.lire_config_pendant(equipement)?.is_some());
        }
    }
    assert_eq!(m.etat()?, EtatMigration::Terminee);
    for (offset, equipement) in ids[398..400].iter().enumerate() {
        let config = m
            .lire_config_pendant(equipement)?
            .ok_or("configuration migrée absente")?;
        assert_eq!(
            texte_feuille(&config, "/ex-mig:conf/interface[name='if0']/desc").as_deref(),
            Some(if offset == 0 {
                "ecriture-0"
            } else {
                "ecriture-1"
            })
        );
    }
    Ok(())
}

#[test]
fn mig_un_million_de_noeuds_machine() -> Resultat<()> {
    // exigence: BRIEF-PERF-7
    let magasin = Arc::new(Magasin::en_memoire()?);
    let a = v1()?;
    let b = v2('A')?;
    let ids = (0..2000).map(id).collect::<Result<Vec<_>, _>>()?;
    for lot in ids.chunks(20) {
        let mut changements = Vec::new();
        for (position, equipement) in lot.iter().enumerate() {
            let config = arbre_avec_interfaces(Arc::clone(&a), position, Some(1500), 100, 63)?;
            let vide = ArbreDonnees::nouveau(Arc::clone(&a));
            changements.push(ChangementEquipement::Fiche {
                equipement: equipement.clone(),
                fiche: Some(b"inventaire-test".to_vec()),
            });
            changements.push(ChangementEquipement::Config {
                equipement: equipement.clone(),
                base: None,
                difference: diff(&vide, &config)?,
            });
        }
        magasin.valider_commit(commit(changements, lot[0].to_string().len() as u64))?;
    }
    let m = migration(Arc::clone(&magasin), a, b, ids, vec![])?;
    assert_eq!(m.rapport().equipements_concernes, 2000);
    assert_eq!(m.rapport().noeuds_retires, 0);
    m.lancer(OptionsMigration::default())?;
    let mut lots = 0;
    loop {
        let debut = std::time::Instant::now();
        let etat = m.executer_lot()?;
        assert!(debut.elapsed() < Duration::from_secs(1));
        lots += 1;
        if etat == EtatMigration::Terminee {
            break;
        }
        assert!(matches!(etat, EtatMigration::EnCours { .. }));
    }
    assert_eq!(lots, 40);
    Ok(())
}
