//! Tests d'acceptation verrouillés (WP611T) : chargement complet des paquets NSO (composants,
//! ordre, versions, archives, rechargement tout ou rien), contre l'API du contrat WP601 (§ 3) et
//! `chargeur::Chargeur`.
//!
//! Tout est fabriqué par le test dans un dossier temporaire unique, supprimé à la fin :
//!
//! - les paquets (métadonnées, YANG, templates, code Python) sont inventés ici ; des paquets de test entièrement synthétiques,
//!   aucune lecture de `docs/` ;
//! - les « modèles `ncs` » sont deux coquilles à l'en-tête de provenance (`tailf-common`,
//!   `tailf-ncs`), écrites dans le dossier du banc et données par `ConfigChargeur::modeles_ncs` :
//!   aucune variable d'environnement n'est exigée ;
//! - les archives (`.tar`, `.tar.gz`, `.tgz`, y compris hostiles) sont construites en mémoire avec
//!   `tar` et `flate2` ; les en-têtes dangereux (`..`, chemin absolu) sont écrits octet par octet ;
//!   aucun gros fichier n'est versionné.
//!
//! Aucun processus Python n'est lancé : le chargeur ne fait que décrire les VM.
//!
//! Choix de lecture (le plus prudent) :
//!
//! - noms d'erreurs du contrat : `DependanceManquante` (et non `PaquetRequisAbsent`) ; champ
//!   `paquets` de `CycleDependances` (et non `cycle`) ;
//! - `PaquetDuplique` : l'erreur est acceptée soit en `Err` de `charger`, soit en erreur de chaque
//!   paquet de ce nom dans l'ensemble ; dans les deux cas aucun des deux n'est actif ;
//! - le mode de chargement des templates effectif est lu dans `PaquetCharge::meta.mode_templates` ;
//! - `EtatPaquet::origine` : seul le préfixe (le répertoire donné) est testé ;
//! - la comparaison des paquets en archive et en dossier porte sur nom, version, statut, composants,
//!   modèles YANG et templates.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use nos_compat::chargeur::{
    Chargeur, ConfigChargeur, EnsemblePaquets, EtatPaquet, LimitesArchive, OptionsRechargement,
    PaquetCharge, StatutComposant, StatutPaquet, contenu_template, resoudre_noms_templates,
};
use nos_compat::erreurs::{ErreurCompat, RaisonRechargement};
use nos_compat::meta_paquet::{
    ESPACE_DE_NOMS_META, GenreComposant, GenreNed, IdentiteNed, ModeChargementTemplates,
    ModeleRappel,
};
use nos_compat::modeles_ncs::ENTETE_PROVENANCE;
use nos_compat::python_pont::ComposantPython;
use proptest::prelude::*;
use tar::{Builder, EntryType, Header};

// ---------------------------------------------------------------------------------------------
// Banc : dossier temporaire, modèles `ncs` factices, configuration
// ---------------------------------------------------------------------------------------------

static COMPTEUR: AtomicUsize = AtomicUsize::new(0);

/// Déballe un résultat avec un message qui montre l'erreur.
fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("résultat inattendu : {e:?}"),
    }
}

/// Dossier temporaire unique, supprimé (droits rendus) à la fin du test.
struct Banc {
    racine: PathBuf,
    externes: Vec<PathBuf>,
}

impl Banc {
    fn nouveau(etiquette: &str) -> Banc {
        let n = COMPTEUR.fetch_add(1, Ordering::SeqCst);
        let racine =
            std::env::temp_dir().join(format!("nos-wp611t-{}-{n}-{etiquette}", std::process::id()));
        let _ = fs::remove_dir_all(&racine);
        ok(fs::create_dir_all(racine.join("paquets")));
        ok(fs::create_dir_all(racine.join("etat")));
        let ncs = racine.join("modeles-ncs");
        ok(fs::create_dir_all(&ncs));
        ok(fs::write(
            ncs.join("tailf-common.yang"),
            format!(
                "{ENTETE_PROVENANCE}\nmodule tailf-common {{ namespace \"urn:nos:test:tailf-common\"; prefix tailf; }}\n"
            ),
        ));
        ok(fs::write(
            ncs.join("tailf-ncs.yang"),
            format!(
                "{ENTETE_PROVENANCE}\nmodule tailf-ncs {{ namespace \"urn:nos:test:tailf-ncs\"; prefix ncs; }}\n"
            ),
        ));
        Banc {
            racine,
            externes: Vec::new(),
        }
    }

    fn chemin(&self, relatif: &str) -> PathBuf {
        self.racine.join(relatif)
    }

    /// Répertoire de paquets par défaut du banc.
    fn paquets(&self) -> PathBuf {
        self.racine.join("paquets")
    }

    fn etat(&self) -> PathBuf {
        self.racine.join("etat")
    }

    fn config(&self) -> ConfigChargeur {
        ConfigChargeur {
            version_ncs_emulee: "6.1.21".to_owned(),
            repertoire_etat: self.etat(),
            limites_archive: LimitesArchive::default(),
            modeles_ncs: Some(self.racine.join("modeles-ncs")),
        }
    }

    fn chargeur(&self) -> Chargeur {
        Chargeur::nouveau(self.config())
    }
}

impl Drop for Banc {
    fn drop(&mut self) {
        rendre_ecrivible(&self.racine);
        let _ = fs::remove_dir_all(&self.racine);
        for e in &self.externes {
            let _ = fs::remove_dir_all(e);
        }
    }
}

/// Rend tout un arbre supprimable (droits 0755 / 0644).
fn rendre_ecrivible(p: &Path) {
    let Ok(md) = fs::symlink_metadata(p) else {
        return;
    };
    if md.is_dir() {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                rendre_ecrivible(&e.path());
            }
        }
    } else if md.is_file() {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
    }
}

/// Met un arbre en lecture seule (fichiers 0444, dossiers 0555).
fn lecture_seule(p: &Path) {
    let Ok(md) = fs::symlink_metadata(p) else {
        return;
    };
    if md.is_dir() {
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                lecture_seule(&e.path());
            }
        }
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o555));
    } else if md.is_file() {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o444));
    }
}

/// Instantané d'un arbre : chemin relatif -> (dossier ?, droits, octets).
fn instantane(dir: &Path) -> BTreeMap<String, (bool, u32, Vec<u8>)> {
    fn parcourir(racine: &Path, dir: &Path, m: &mut BTreeMap<String, (bool, u32, Vec<u8>)>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            let rel = p
                .strip_prefix(racine)
                .map(|r| r.display().to_string())
                .unwrap_or_default();
            let mode = md.permissions().mode() & 0o7777;
            if md.is_dir() {
                m.insert(rel, (true, mode, Vec::new()));
                parcourir(racine, &p, m);
            } else if md.is_file() {
                m.insert(rel, (false, mode, fs::read(&p).unwrap_or_default()));
            } else {
                m.insert(rel, (false, mode, b"autre".to_vec()));
            }
        }
    }
    let mut m = BTreeMap::new();
    parcourir(dir, dir, &mut m);
    m
}

/// Noms (dernier composant) de tout ce qui se trouve sous `dir`, récursivement.
fn tous_les_noms(dir: &Path) -> Vec<String> {
    let mut noms = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            noms.push(e.file_name().to_string_lossy().into_owned());
            if let Ok(md) = fs::symlink_metadata(e.path())
                && md.is_dir()
            {
                noms.extend(tous_les_noms(&e.path()));
            }
        }
    }
    noms
}

// ---------------------------------------------------------------------------------------------
// Fabrication de paquets
// ---------------------------------------------------------------------------------------------

/// Un paquet de test, inventé : métadonnées, YANG, templates, code Python.
#[derive(Clone)]
struct PaquetTest {
    nom: String,
    version: String,
    ncs_min: Vec<String>,
    ncs_max: Vec<String>,
    vm: Option<String>,
    callpoint: Option<String>,
    requis: Vec<(String, Option<String>, Option<String>)>,
    supportes: Vec<(String, String)>,
    expressions: Vec<String>,
    composants: Vec<String>,
    templates: Vec<(String, String)>,
    yang_extra: String,
    sans_yang: bool,
    python: Option<String>,
    autres: Vec<(String, Vec<u8>)>,
}

impl PaquetTest {
    fn new(nom: &str) -> PaquetTest {
        PaquetTest {
            nom: nom.to_owned(),
            version: "1.0".to_owned(),
            ncs_min: Vec::new(),
            ncs_max: Vec::new(),
            vm: None,
            callpoint: None,
            requis: Vec::new(),
            supportes: Vec::new(),
            expressions: Vec::new(),
            composants: Vec::new(),
            templates: Vec::new(),
            yang_extra: String::new(),
            sans_yang: false,
            python: None,
            autres: Vec::new(),
        }
    }

    fn version(mut self, v: &str) -> PaquetTest {
        self.version = v.to_owned();
        self
    }

    fn min_ncs(mut self, v: &str) -> PaquetTest {
        self.ncs_min.push(v.to_owned());
        self
    }

    fn max_ncs(mut self, v: &str) -> PaquetTest {
        self.ncs_max.push(v.to_owned());
        self
    }

    fn vm(mut self, nom: &str) -> PaquetTest {
        self.vm = Some(nom.to_owned());
        self
    }

    fn callpoint(mut self, c: &str) -> PaquetTest {
        self.callpoint = Some(c.to_owned());
        self
    }

    fn requiert(mut self, nom: &str) -> PaquetTest {
        self.requis.push((nom.to_owned(), None, None));
        self
    }

    fn requiert_bornes(mut self, nom: &str, min: Option<&str>, max: Option<&str>) -> PaquetTest {
        self.requis.push((
            nom.to_owned(),
            min.map(str::to_owned),
            max.map(str::to_owned),
        ));
        self
    }

    fn supporte(mut self, espace: &str, nom: &str) -> PaquetTest {
        self.supportes.push((espace.to_owned(), nom.to_owned()));
        self
    }

    fn expression(mut self, e: &str) -> PaquetTest {
        self.expressions.push(e.to_owned());
        self
    }

    fn composant(mut self, xml: String) -> PaquetTest {
        self.composants.push(xml);
        self
    }

    fn template(mut self, nom: &str, texte: &str) -> PaquetTest {
        self.templates.push((nom.to_owned(), texte.to_owned()));
        self
    }

    fn yang_extra(mut self, texte: &str) -> PaquetTest {
        self.yang_extra = texte.to_owned();
        self
    }

    fn sans_yang(mut self) -> PaquetTest {
        self.sans_yang = true;
        self
    }

    fn python(mut self, code: &str) -> PaquetTest {
        self.python = Some(code.to_owned());
        self
    }

    fn fichier(mut self, relatif: &str, octets: &[u8]) -> PaquetTest {
        self.autres.push((relatif.to_owned(), octets.to_vec()));
        self
    }

    /// Nom du module YANG du paquet.
    fn module(&self) -> String {
        format!("m-{}", self.nom)
    }

    fn meta_xml(&self) -> String {
        let mut x = format!(
            "<ncs-package xmlns=\"{ESPACE_DE_NOMS_META}\">\n  <name>{}</name>\n  <package-version>{}</package-version>\n",
            self.nom, self.version
        );
        for v in &self.ncs_min {
            x.push_str(&format!("  <ncs-min-version>{v}</ncs-min-version>\n"));
        }
        for v in &self.ncs_max {
            x.push_str(&format!("  <ncs-max-version>{v}</ncs-max-version>\n"));
        }
        if self.vm.is_some() || self.callpoint.is_some() {
            x.push_str("  <python-package>\n");
            if let Some(vm) = &self.vm {
                x.push_str(&format!("    <vm-name>{vm}</vm-name>\n"));
            }
            if let Some(c) = &self.callpoint {
                x.push_str(&format!("    <callpoint-model>{c}</callpoint-model>\n"));
            }
            x.push_str("  </python-package>\n");
        }
        for (t, _) in &self.templates {
            x.push_str(&format!("  <templates>{t}</templates>\n"));
        }
        for (espace, nom) in &self.supportes {
            x.push_str(&format!(
                "  <supported-ned-id xmlns:n=\"{espace}\">n:{nom}</supported-ned-id>\n"
            ));
        }
        for e in &self.expressions {
            x.push_str(&format!(
                "  <supported-ned-id-match>{e}</supported-ned-id-match>\n"
            ));
        }
        for (nom, min, max) in &self.requis {
            x.push_str(&format!("  <required-package>\n    <name>{nom}</name>\n"));
            if let Some(m) = min {
                x.push_str(&format!("    <min-version>{m}</min-version>\n"));
            }
            if let Some(m) = max {
                x.push_str(&format!("    <max-version>{m}</max-version>\n"));
            }
            x.push_str("  </required-package>\n");
        }
        for c in &self.composants {
            x.push_str(c);
            x.push('\n');
        }
        x.push_str("</ncs-package>\n");
        x
    }

    /// Fichiers du paquet, chemins relatifs à son dossier.
    fn fichiers(&self) -> Vec<(String, Vec<u8>)> {
        let mut f = vec![(
            "package-meta-data.xml".to_owned(),
            self.meta_xml().into_bytes(),
        )];
        if !self.sans_yang {
            let texte = format!(
                "module {m} {{\n  namespace \"urn:nos:test:{m}\";\n  prefix p;\n  container c {{\n    leaf x {{ type string; }}\n    {extra}\n  }}\n}}\n",
                m = self.module(),
                extra = self.yang_extra
            );
            f.push((
                format!("src/yang/{}.yang", self.module()),
                texte.into_bytes(),
            ));
        }
        for (nom, texte) in &self.templates {
            let xml = format!(
                "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"><!-- {texte} --></config-template>\n"
            );
            f.push((format!("templates/{nom}.xml"), xml.into_bytes()));
        }
        if let Some(code) = &self.python {
            let py = self.nom.replace('-', "_");
            f.push((
                format!("python/{py}/__init__.py"),
                code.clone().into_bytes(),
            ));
        }
        for (rel, octets) in &self.autres {
            f.push((rel.clone(), octets.clone()));
        }
        f
    }

    /// Écrit le paquet sous `dossier/<nom>/` ; rend ce dossier.
    fn ecrire(&self, dossier: &Path) -> PathBuf {
        let base = dossier.join(&self.nom);
        for (rel, octets) in self.fichiers() {
            let chemin = base.join(&rel);
            if let Some(parent) = chemin.parent() {
                ok(fs::create_dir_all(parent));
            }
            ok(fs::write(&chemin, octets));
        }
        base
    }

    /// Dossier `python/` du paquet, sous `dossier`.
    fn dossier_python(&self, dossier: &Path) -> PathBuf {
        dossier.join(&self.nom).join("python")
    }
}

/// Paquet de services Python, avec une application `app-<nom>`.
fn app_python(nom: &str, vm: Option<&str>) -> PaquetTest {
    let py = nom.replace('-', "_");
    let p = PaquetTest::new(nom)
        .composant(comp_python(
            &format!("app-{nom}"),
            &format!("{py}.main.App"),
        ))
        .python("# v1\n");
    match vm {
        Some(v) => p.vm(v),
        None => p,
    }
}

fn comp_python(nom: &str, classe: &str) -> String {
    format!(
        "  <component>\n    <name>{nom}</name>\n    <application>\n      <python-class-name>{classe}</python-class-name>\n    </application>\n  </component>"
    )
}

fn comp_application_java(nom: &str) -> String {
    format!(
        "  <component>\n    <name>{nom}</name>\n    <application>\n      <java-class-name>test.App</java-class-name>\n    </application>\n  </component>"
    )
}

fn comp_callback_java(nom: &str) -> String {
    format!(
        "  <component>\n    <name>{nom}</name>\n    <callback>\n      <java-class-name>test.Rappel</java-class-name>\n    </callback>\n  </component>"
    )
}

fn comp_ned_netconf(nom: &str, espace: &str, ned: &str) -> String {
    format!(
        "  <component>\n    <name>{nom}</name>\n    <ned>\n      <netconf>\n        <ned-id xmlns:n=\"{espace}\">n:{ned}</ned-id>\n      </netconf>\n      <device>\n        <vendor>Fictif</vendor>\n      </device>\n    </ned>\n  </component>"
    )
}

fn comp_ned_autre(nom: &str, sorte: &str, espace: &str, ned: &str) -> String {
    let java = if sorte == "snmp" {
        ""
    } else {
        "<java-class-name>test.Ned</java-class-name>"
    };
    format!(
        "  <component>\n    <name>{nom}</name>\n    <ned>\n      <{sorte}>\n        <ned-id xmlns:n=\"{espace}\">n:{ned}</ned-id>\n        {java}\n      </{sorte}>\n    </ned>\n  </component>"
    )
}

// ---------------------------------------------------------------------------------------------
// Aides de lecture de l'ensemble
// ---------------------------------------------------------------------------------------------

async fn charge(banc: &Banc, chemins: &[PathBuf]) -> (Chargeur, Arc<EnsemblePaquets>) {
    let c = banc.chargeur();
    let e = ok(c.charger(chemins).await);
    (c, e)
}

fn paquet<'a>(e: &'a EnsemblePaquets, nom: &str) -> Option<&'a PaquetCharge> {
    e.paquets.iter().find(|p| p.etat.nom == nom)
}

fn noms(e: &EnsemblePaquets) -> Vec<String> {
    e.paquets.iter().map(|p| p.etat.nom.clone()).collect()
}

fn statut(e: &EnsemblePaquets, nom: &str) -> Option<StatutPaquet> {
    paquet(e, nom).map(|p| p.etat.statut)
}

fn erreur_de(e: &EnsemblePaquets, nom: &str) -> Option<ErreurCompat> {
    paquet(e, nom).and_then(|p| p.etat.erreur.clone())
}

fn tous_actifs(e: &EnsemblePaquets) -> bool {
    e.paquets
        .iter()
        .all(|p| p.etat.statut == StatutPaquet::Actif && p.etat.erreur.is_none())
}

fn noms_templates(p: &PaquetCharge) -> Vec<String> {
    p.paquet
        .as_ref()
        .map(|q| q.templates().iter().map(|t| t.nom().to_owned()).collect())
        .unwrap_or_default()
}

fn canon(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Résumé comparable d'un ensemble (paquet en archive ou en dossier).
type Resume = Vec<(
    String,
    String,
    StatutPaquet,
    Vec<String>,
    usize,
    Vec<String>,
)>;

fn resume(e: &EnsemblePaquets) -> Resume {
    e.paquets
        .iter()
        .map(|p| {
            (
                p.etat.nom.clone(),
                p.etat.version.clone(),
                p.etat.statut,
                p.etat.composants.iter().map(|c| c.nom.clone()).collect(),
                p.paquet.as_ref().map_or(0, |q| q.modeles_yang().len()),
                noms_templates(p),
            )
        })
        .collect()
}

fn texte_vec(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

// ---------------------------------------------------------------------------------------------
// Fabrication d'archives
// ---------------------------------------------------------------------------------------------

type Entree = (Header, Vec<u8>);

/// En-tête écrit octet par octet : aucune validation de chemin (pour les archives hostiles).
fn en_tete(chemin: &str, genre: EntryType, mode: u32, taille: u64, lien: Option<&str>) -> Header {
    let mut h = Header::new_gnu();
    {
        let vieux = h.as_old_mut();
        let n = chemin.len().min(100);
        vieux.name[..n].copy_from_slice(&chemin.as_bytes()[..n]);
        if let Some(l) = lien {
            let m = l.len().min(100);
            vieux.linkname[..m].copy_from_slice(&l.as_bytes()[..m]);
        }
    }
    h.set_entry_type(genre);
    h.set_mode(mode);
    h.set_size(taille);
    h.set_mtime(0);
    h.set_cksum();
    h
}

fn entree_fichier(chemin: &str, octets: Vec<u8>) -> Entree {
    (
        en_tete(chemin, EntryType::Regular, 0o644, octets.len() as u64, None),
        octets,
    )
}

fn entree_dossier(chemin: &str) -> Entree {
    (
        en_tete(chemin, EntryType::Directory, 0o755, 0, None),
        Vec::new(),
    )
}

/// Entrées d'une archive de paquet : dossiers puis fichiers, sous `<nom>/`.
fn entrees_paquet(p: &PaquetTest) -> Vec<Entree> {
    let mut dossiers: Vec<String> = vec![format!("{}/", p.nom)];
    let mut fichiers = Vec::new();
    for (rel, octets) in p.fichiers() {
        let complet = format!("{}/{rel}", p.nom);
        let mut parties: Vec<&str> = rel.split('/').collect();
        parties.pop();
        let mut courant = p.nom.clone();
        for part in parties {
            courant = format!("{courant}/{part}");
            let d = format!("{courant}/");
            if !dossiers.contains(&d) {
                dossiers.push(d);
            }
        }
        fichiers.push(entree_fichier(&complet, octets));
    }
    let mut e: Vec<Entree> = dossiers.iter().map(|d| entree_dossier(d)).collect();
    e.extend(fichiers);
    e
}

fn archive(entrees: &[Entree], gz: bool) -> Vec<u8> {
    if gz {
        let mut b = Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (h, d) in entrees {
            ok(b.append(h, d.as_slice()));
        }
        let enc = ok(b.into_inner());
        ok(enc.finish())
    } else {
        let mut b = Builder::new(Vec::new());
        for (h, d) in entrees {
            ok(b.append(h, d.as_slice()));
        }
        ok(b.into_inner())
    }
}

fn ecrire_archive(chemin: &Path, entrees: &[Entree], gz: bool) {
    if let Some(parent) = chemin.parent() {
        ok(fs::create_dir_all(parent));
    }
    ok(fs::write(chemin, archive(entrees, gz)));
}

// =============================================================================================
// Ordre, versions, doublons
// =============================================================================================

// exigence: NSO-PKG-STRUCTURE-01, NSO-PKG-STRUCTURE-02, NSO-PKG-STRUCTURE-06, BRIEF-PROD-7
#[tokio::test]
async fn charge_trois_paquets_independants() {
    let banc = Banc::nouveau("trois");
    for n in ["p1", "p2", "p3"] {
        PaquetTest::new(n)
            .template("t1", &format!("contenu de {n}"))
            .ecrire(&banc.paquets());
    }
    let (chargeur, ensemble) = charge(&banc, &[banc.paquets()]).await;
    assert_eq!(noms(&ensemble), ["p1", "p2", "p3"]);
    assert!(tous_actifs(&ensemble));
    for n in ["p1", "p2", "p3"] {
        let Some(p) = paquet(&ensemble, n) else {
            panic!("paquet {n} absent");
        };
        let Some(contenu) = p.paquet.as_ref() else {
            panic!("paquet {n} sans contenu");
        };
        let module = format!("src/yang/m-{n}.yang");
        assert_eq!(contenu.modeles_yang().len(), 1);
        assert!(contenu.modeles_yang()[0].ends_with(Path::new(&module)));
        assert_eq!(noms_templates(p), ["t1"]);
        let texte = ok(contenu_template(&contenu.templates()[0]));
        assert!(texte.contains(&format!("contenu de {n}")));
    }
    let contexte = ensemble.contexte_yang.clone();
    let Some(ctx) = contexte else {
        panic!("contexte YANG absent");
    };
    assert!(ctx.module_ref("tailf-ncs").is_some());
    for n in ["m-p1", "m-p2", "m-p3"] {
        assert!(ctx.module_ref(n).is_some(), "module {n} non compilé");
    }
    let q: Vec<_> = ensemble
        .paquets
        .iter()
        .filter_map(|p| p.paquet.clone())
        .collect();
    let cles = resoudre_noms_templates(&q);
    assert!(cles.contains_key("p1:t1") && cles.contains_key("p3:t1"));
    assert_eq!(chargeur.etat().len(), 3);
}

// exigence: NSO-PKG-META-07
#[tokio::test]
async fn ordre_selon_required_package() {
    let banc = Banc::nouveau("ordre");
    PaquetTest::new("a").requiert("b").ecrire(&banc.paquets());
    PaquetTest::new("b").requiert("c").ecrire(&banc.paquets());
    PaquetTest::new("c").ecrire(&banc.paquets());
    let (_c, premier) = charge(&banc, &[banc.paquets()]).await;
    assert_eq!(noms(&premier), ["c", "b", "a"]);
    assert!(tous_actifs(&premier));
    let (_c2, second) = charge(&banc, &[banc.paquets()]).await;
    assert_eq!(noms(&second), noms(&premier));
}

// exigence: NSO-PKG-META-07
#[tokio::test]
async fn paquet_requis_absent_isole_le_paquet() {
    let banc = Banc::nouveau("absent");
    PaquetTest::new("a").requiert("x").ecrire(&banc.paquets());
    PaquetTest::new("b").ecrire(&banc.paquets());
    PaquetTest::new("c").ecrire(&banc.paquets());
    let (_c, e) = charge(&banc, &[banc.paquets()]).await;
    assert_eq!(statut(&e, "a"), Some(StatutPaquet::Erreur));
    assert!(matches!(
        erreur_de(&e, "a"),
        Some(ErreurCompat::DependanceManquante { ref paquet, ref requis })
            if paquet == "a" && requis == "x"
    ));
    assert_eq!(statut(&e, "b"), Some(StatutPaquet::Actif));
    assert_eq!(statut(&e, "c"), Some(StatutPaquet::Actif));
    assert_eq!(noms(&e).last().map(String::as_str), Some("a"));
}

// exigence: NSO-PKG-VERSION-02
#[tokio::test]
async fn version_requise_incompatible() {
    let banc = Banc::nouveau("versionreq");
    let d = banc.paquets();
    PaquetTest::new("a")
        .requiert_bornes("b", Some("2.0"), None)
        .ecrire(&d);
    PaquetTest::new("b").version("1.5").ecrire(&d);
    PaquetTest::new("c")
        .requiert_bornes("dd", None, Some("1.0"))
        .ecrire(&d);
    PaquetTest::new("dd").version("1.5").ecrire(&d);
    // Comparaisons numériques : 1.10 >= 1.9 et 1.9 <= 1.10 (jamais du texte).
    PaquetTest::new("e")
        .requiert_bornes("f", Some("1.9"), None)
        .ecrire(&d);
    PaquetTest::new("f").version("1.10").ecrire(&d);
    PaquetTest::new("g")
        .requiert_bornes("h", None, Some("1.10"))
        .ecrire(&d);
    PaquetTest::new("h").version("1.9").ecrire(&d);
    let (_c, e) = charge(&banc, &[d]).await;
    let Some(ErreurCompat::VersionRequiseIncompatible {
        paquet,
        requis,
        trouvee,
        contrainte,
    }) = erreur_de(&e, "a")
    else {
        panic!("a : VersionRequiseIncompatible attendue");
    };
    assert_eq!(
        (paquet.as_str(), requis.as_str(), trouvee.as_str()),
        ("a", "b", "1.5")
    );
    assert!(contrainte.contains("2.0"), "borne absente : {contrainte}");
    let Some(ErreurCompat::VersionRequiseIncompatible {
        requis,
        trouvee,
        contrainte,
        ..
    }) = erreur_de(&e, "c")
    else {
        panic!("c : VersionRequiseIncompatible attendue (max-version)");
    };
    assert_eq!((requis.as_str(), trouvee.as_str()), ("dd", "1.5"));
    assert!(contrainte.contains("1.0"), "borne absente : {contrainte}");
    assert_eq!(statut(&e, "e"), Some(StatutPaquet::Actif));
    assert_eq!(statut(&e, "g"), Some(StatutPaquet::Actif));
    assert_eq!(statut(&e, "b"), Some(StatutPaquet::Actif));
}

// exigence: NSO-PKG-META-07
#[tokio::test]
async fn cycle_de_dependances() {
    let banc = Banc::nouveau("cycle");
    let d = banc.paquets();
    PaquetTest::new("a").requiert("b").ecrire(&d);
    PaquetTest::new("b").requiert("a").ecrire(&d);
    PaquetTest::new("c").requiert("c").ecrire(&d);
    PaquetTest::new("z").ecrire(&d);
    let (_c, e) = charge(&banc, &[d]).await;
    for n in ["a", "b"] {
        let Some(ErreurCompat::CycleDependances { paquets }) = erreur_de(&e, n) else {
            panic!("{n} : CycleDependances attendue");
        };
        assert!(paquets.contains(&"a".to_owned()) && paquets.contains(&"b".to_owned()));
        assert_eq!(statut(&e, n), Some(StatutPaquet::Erreur));
    }
    let Some(ErreurCompat::CycleDependances { paquets }) = erreur_de(&e, "c") else {
        panic!("c : CycleDependances attendue (auto-dépendance)");
    };
    assert!(paquets.contains(&"c".to_owned()));
    assert_eq!(statut(&e, "z"), Some(StatutPaquet::Actif));
}

// exigence: NSO-PKG-META-02, NSO-PKG-META-03
#[tokio::test]
async fn nom_de_paquet_en_double() {
    let banc = Banc::nouveau("double");
    let d1 = banc.chemin("d1");
    let d2 = banc.chemin("d2");
    PaquetTest::new("dup").version("1.0").ecrire(&d1);
    PaquetTest::new("autre").ecrire(&d1);
    PaquetTest::new("dup").version("2.0").ecrire(&d2);
    let c = banc.chargeur();
    match c.charger(&[d1.clone(), d2.clone()]).await {
        Ok(e) => {
            let doubles: Vec<&PaquetCharge> =
                e.paquets.iter().filter(|p| p.etat.nom == "dup").collect();
            assert!(
                doubles
                    .iter()
                    .all(|p| p.etat.statut == StatutPaquet::Erreur),
                "aucun des deux ne doit être actif : {e:?}"
            );
            let erreurs: Vec<ErreurCompat> = doubles
                .iter()
                .filter_map(|p| p.etat.erreur.clone())
                .collect();
            assert!(!erreurs.is_empty());
            for er in erreurs {
                let ErreurCompat::PaquetDuplique { nom, chemins } = er else {
                    panic!("PaquetDuplique attendue");
                };
                assert_eq!(nom, "dup");
                assert_eq!(chemins.len(), 2);
                assert!(chemins.iter().any(|p| p.starts_with(&d1)));
                assert!(chemins.iter().any(|p| p.starts_with(&d2)));
            }
            assert_eq!(statut(&e, "autre"), Some(StatutPaquet::Actif));
        }
        Err(err) => {
            assert!(
                matches!(err, ErreurCompat::PaquetDuplique { .. }),
                "{err:?}"
            );
        }
    }
}

// exigence: NSO-PKG-VERSION-01
#[tokio::test]
async fn ncs_min_version_superieure_a_la_version_emulee() {
    let banc = Banc::nouveau("ncsver");
    let d = banc.paquets();
    PaquetTest::new("min67").min_ncs("6.7").ecrire(&d);
    PaquetTest::new("max60").max_ncs("6.0").ecrire(&d);
    PaquetTest::new("min61").min_ncs("6.1").ecrire(&d);
    PaquetTest::new("min6121").min_ncs("6.1.21").ecrire(&d);
    // 6.1.9 est plus petit que 6.1.21 (jamais comparé comme du texte).
    PaquetTest::new("min619").min_ncs("6.1.9").ecrire(&d);
    PaquetTest::new("max6121").max_ncs("6.1.21").ecrire(&d);
    let (_c, e) = charge(&banc, &[d]).await;
    let Some(ErreurCompat::VersionNcsIncompatible {
        paquet,
        min,
        emulee,
        ..
    }) = erreur_de(&e, "min67")
    else {
        panic!("min67 : VersionNcsIncompatible attendue");
    };
    assert_eq!(paquet, "min67");
    assert_eq!(min, ["6.7"]);
    assert_eq!(emulee, "6.1.21");
    let Some(ErreurCompat::VersionNcsIncompatible { max, .. }) = erreur_de(&e, "max60") else {
        panic!("max60 : VersionNcsIncompatible attendue");
    };
    assert_eq!(max, ["6.0"]);
    for n in ["min61", "min6121", "min619", "max6121"] {
        assert_eq!(
            statut(&e, n),
            Some(StatutPaquet::Actif),
            "{n} refusé à tort"
        );
    }
}

// exigence: BRIEF-PROD-8
#[tokio::test]
async fn version_emulee_par_defaut_6_1_21() {
    assert_eq!(ConfigChargeur::default().version_ncs_emulee, "6.1.21");
    let banc = Banc::nouveau("emulee");
    PaquetTest::new("neuf")
        .min_ncs("6.7")
        .ecrire(&banc.paquets());
    let mut config = banc.config();
    config.version_ncs_emulee = "6.7".to_owned();
    let c = Chargeur::nouveau(config);
    let e = ok(c.charger(&[banc.paquets()]).await);
    assert_eq!(e.version_ncs_emulee, "6.7");
    assert_eq!(statut(&e, "neuf"), Some(StatutPaquet::Actif));
    let (_c, defaut) = charge(&banc, &[banc.paquets()]).await;
    assert_eq!(defaut.version_ncs_emulee, "6.1.21");
    assert_eq!(statut(&defaut, "neuf"), Some(StatutPaquet::Erreur));
}

// =============================================================================================
// Fichiers compilés, YANG source
// =============================================================================================

// exigence: BRIEF-JUR-1
#[tokio::test]
async fn fichiers_compiles_jamais_lus() {
    let banc = Banc::nouveau("compiles");
    let dossier = PaquetTest::new("livre")
        .template("t", "x")
        .fichier("load-dir/x.fxs", b"binaire")
        .fichier("private-jar/a.jar", b"binaire")
        .fichier("shared-jar/b.jar", b"binaire")
        .fichier("ncsc-out/c.ccl", b"binaire")
        .ecrire(&banc.paquets());
    for rel in [
        "load-dir/x.fxs",
        "private-jar/a.jar",
        "shared-jar/b.jar",
        "ncsc-out/c.ccl",
    ] {
        ok(fs::set_permissions(
            dossier.join(rel),
            fs::Permissions::from_mode(0o0),
        ));
    }
    // Liens pendants : toute tentative d'ouverture échouerait.
    ok(std::os::unix::fs::symlink(
        "/inexistant-nos-wp611t",
        dossier.join("load-dir/pendant.fxs"),
    ));
    ok(std::os::unix::fs::symlink(
        "/inexistant-nos-wp611t",
        dossier.join("ncsc-out/pendant.ccl"),
    ));
    let (_c, e) = charge(&banc, &[banc.paquets()]).await;
    assert_eq!(statut(&e, "livre"), Some(StatutPaquet::Actif));
    assert!(erreur_de(&e, "livre").is_none());
    assert!(tous_actifs(&e));
}

// exigence: BRIEF-JUR-1
#[tokio::test]
async fn paquet_livre_compile_sans_yang_source() {
    let banc = Banc::nouveau("sansyang");
    let dossier = PaquetTest::new("compile")
        .sans_yang()
        .fichier("load-dir/x.fxs", b"binaire")
        .ecrire(&banc.paquets());
    ok(fs::set_permissions(
        dossier.join("load-dir/x.fxs"),
        fs::Permissions::from_mode(0o0),
    ));
    ok(std::os::unix::fs::symlink(
        "/inexistant-nos-wp611t",
        dossier.join("load-dir/pendant.fxs"),
    ));
    PaquetTest::new("sain").ecrire(&banc.paquets());
    let (_c, e) = charge(&banc, &[banc.paquets()]).await;
    assert_eq!(statut(&e, "compile"), Some(StatutPaquet::Erreur));
    assert!(matches!(
        erreur_de(&e, "compile"),
        Some(ErreurCompat::YangSourceAbsent { ref paquet }) if paquet == "compile"
    ));
    assert_eq!(statut(&e, "sain"), Some(StatutPaquet::Actif));
}

// =============================================================================================
// Composants
// =============================================================================================

const ESPACE_NED: &str = "urn:nos:test:ned-id/ned-demo";

// exigence: NSO-PKG-NEDID-01, BRIEF-PROD-3, NSO-PKG-COMPOSANT-02
#[tokio::test]
async fn ned_netconf_associe_a_un_profil() {
    let banc = Banc::nouveau("nedprofil");
    PaquetTest::new("ned-demo")
        .composant(comp_ned_netconf("ned-demo", ESPACE_NED, "ned-demo"))
        .ecrire(&banc.paquets());
    let c = banc.chargeur();
    c.associer_ned_id(IdentiteNed::nouveau(ESPACE_NED, "ned-demo"), "profil-a");
    let e = ok(c.charger(&[banc.paquets()]).await);
    assert_eq!(statut(&e, "ned-demo"), Some(StatutPaquet::Actif));
    let Some(p) = paquet(&e, "ned-demo") else {
        panic!("paquet absent");
    };
    assert_eq!(p.etat.composants.len(), 1);
    let comp = &p.etat.composants[0];
    assert_eq!(comp.statut, StatutComposant::Actif);
    assert_eq!(comp.profil.as_deref(), Some("profil-a"));
    assert!(matches!(
        comp.genre,
        GenreComposant::Ned(ref d) if d.genre == GenreNed::Netconf
    ));
    assert_eq!(
        comp.classe,
        Some(IdentiteNed::nouveau(ESPACE_NED, "ned-demo").to_string())
    );
    assert!(
        c.definitions_vm().is_empty(),
        "un NED NETCONF n'a aucune VM"
    );
}

// exigence: NSO-DEVICE-NEDID-04, NSO-PKG-NEDID-01
#[tokio::test]
async fn ned_netconf_sans_profil() {
    let banc = Banc::nouveau("nedsansprofil");
    app_python("mixte", None)
        .composant(comp_ned_netconf("ned-sans", ESPACE_NED, "ned-sans"))
        .ecrire(&banc.paquets());
    PaquetTest::new("service")
        .template("t", "x")
        .ecrire(&banc.paquets());
    let (c, e) = charge(&banc, &[banc.paquets()]).await;
    assert_eq!(statut(&e, "service"), Some(StatutPaquet::Actif));
    assert_eq!(statut(&e, "mixte"), Some(StatutPaquet::Actif));
    let Some(p) = paquet(&e, "mixte") else {
        panic!("paquet mixte absent");
    };
    let Some(ned) = p.etat.composants.iter().find(|c| c.nom == "ned-sans") else {
        panic!("composant ned-sans absent");
    };
    assert_eq!(ned.statut, StatutComposant::NedSansProfil);
    assert!(matches!(
        ned.erreur,
        Some(ErreurCompat::NedSansProfil { ref paquet, ref ned_id })
            if paquet == "mixte" && ned_id.contains("ned-sans")
    ));
    let Some(app) = p.etat.composants.iter().find(|c| c.nom == "app-mixte") else {
        panic!("composant app-mixte absent");
    };
    assert_eq!(app.statut, StatutComposant::Actif);
    assert_eq!(c.definitions_vm().len(), 1);
}

// exigence: NSO-PKG-COMPOSANT-02, NSO-PKG-COMPOSANT-03
#[tokio::test]
async fn composant_java_ou_ned_cli_refuse() {
    let banc = Banc::nouveau("java");
    app_python("melange", None)
        .composant(comp_application_java("app-java"))
        .composant(comp_callback_java("rappel-java"))
        .composant(comp_ned_autre("ned-cli", "cli", ESPACE_NED, "ned-cli"))
        .composant(comp_ned_autre(
            "ned-generique",
            "generic",
            ESPACE_NED,
            "ned-generique",
        ))
        .composant(comp_ned_autre("ned-snmp", "snmp", ESPACE_NED, "ned-snmp"))
        .ecrire(&banc.paquets());
    let (c, e) = charge(&banc, &[banc.paquets()]).await;
    // Choix du contrat : le reste du paquet est chargé, le composant refusé est `NonSupporte`.
    assert_eq!(statut(&e, "melange"), Some(StatutPaquet::Actif));
    let Some(p) = paquet(&e, "melange") else {
        panic!("paquet absent");
    };
    for (nom, mot) in [
        ("app-java", "java"),
        ("rappel-java", "java"),
        ("ned-cli", "cli"),
        ("ned-generique", "generique"),
        ("ned-snmp", "snmp"),
    ] {
        let Some(comp) = p.etat.composants.iter().find(|c| c.nom == nom) else {
            panic!("composant {nom} absent");
        };
        assert_eq!(comp.statut, StatutComposant::NonSupporte, "{nom}");
        let Some(ErreurCompat::ComposantNonSupporte {
            paquet,
            composant,
            genre,
        }) = comp.erreur.clone()
        else {
            panic!("{nom} : ComposantNonSupporte attendue");
        };
        assert_eq!((paquet.as_str(), composant.as_str()), ("melange", nom));
        assert!(genre.contains(mot), "genre « {genre} » ne nomme pas {mot}");
    }
    let Some(app) = p.etat.composants.iter().find(|c| c.nom == "app-melange") else {
        panic!("composant Python absent");
    };
    assert_eq!(app.statut, StatutComposant::Actif);
    assert_eq!(c.definitions_vm().len(), 1);
}

// =============================================================================================
// Machines virtuelles Python
// =============================================================================================

// exigence: NSO-PYAPI-VM-01, NSO-PYAPI-VM-02, NSO-PYAPI-VM-03, NSO-PKG-STRUCTURE-07
#[tokio::test]
async fn vm_regroupees_par_vm_name_et_pythonpath() {
    let banc = Banc::nouveau("vm");
    let d = banc.paquets();
    let paquet_d = PaquetTest::new("d").python("# bibliotheque\n");
    paquet_d.ecrire(&d);
    let a = app_python("a", Some("vm-ab")).requiert("d");
    a.ecrire(&d);
    let b = app_python("b", Some("vm-ab"));
    b.ecrire(&d);
    let c = app_python("c", None);
    c.ecrire(&d);
    let (chargeur, e) = charge(&banc, std::slice::from_ref(&d)).await;
    assert!(tous_actifs(&e));
    let vms = chargeur.definitions_vm();
    assert_eq!(
        vms.iter().map(|v| v.nom.as_str()).collect::<Vec<_>>(),
        ["c", "vm-ab"]
    );
    let vm_c = &vms[0];
    assert_eq!(vm_c.paquets, ["c"]);
    assert_eq!(
        vm_c.python_path
            .iter()
            .map(|p| canon(p))
            .collect::<Vec<_>>(),
        [canon(&c.dossier_python(&d))]
    );
    let vm_ab = &vms[1];
    let mut membres = vm_ab.paquets.clone();
    membres.sort();
    assert_eq!(membres, ["a", "b"]);
    assert_eq!(
        vm_ab
            .python_path
            .iter()
            .map(|p| canon(p))
            .collect::<Vec<_>>(),
        [
            canon(&a.dossier_python(&d)),
            canon(&b.dossier_python(&d)),
            canon(&paquet_d.dossier_python(&d))
        ]
    );
    assert_eq!(vm_ab.modele_rappel, ModeleRappel::Threading);
    assert!(vm_ab.composants.contains(&ComposantPython {
        paquet: "a".to_owned(),
        composant: "app-a".to_owned(),
        classe: "a.main.App".to_owned(),
        phase_demarrage: None,
    }));
    assert!(vm_ab.composants.iter().any(|c| c.paquet == "b"));
    assert_eq!(
        paquet(&e, "a").and_then(|p| p.etat.vm.clone()).as_deref(),
        Some("vm-ab")
    );
    assert_eq!(
        paquet(&e, "c").and_then(|p| p.etat.vm.clone()).as_deref(),
        Some("c")
    );
    assert_eq!(paquet(&e, "d").and_then(|p| p.etat.vm.clone()), None);
}

// exigence: NSO-PYAPI-VM-05, NSO-PKG-META-04
#[tokio::test]
async fn callpoint_multiprocessing_donne_une_vm_threading() {
    let banc = Banc::nouveau("multiproc");
    app_python("mp", Some("vm-mp"))
        .callpoint("multiprocessing")
        .ecrire(&banc.paquets());
    app_python("th", Some("vm-th"))
        .callpoint("threading")
        .ecrire(&banc.paquets());
    let (c, e) = charge(&banc, &[banc.paquets()]).await;
    let vms = c.definitions_vm();
    let Some(vm) = vms.iter().find(|v| v.nom == "vm-mp") else {
        panic!("VM vm-mp absente : {vms:?}");
    };
    assert_eq!(vm.modele_rappel, ModeleRappel::Threading);
    assert_eq!(statut(&e, "mp"), Some(StatutPaquet::Actif));
    assert!(
        !c.etat()
            .iter()
            .find(|p| p.nom == "mp")
            .map(|p| p.avertissements.clone())
            .unwrap_or_default()
            .is_empty(),
        "un avertissement est attendu pour multiprocessing"
    );
    assert!(
        paquet(&e, "th")
            .map(|p| p.etat.avertissements.is_empty())
            .unwrap_or(false),
        "threading ne donne aucun avertissement"
    );
}

// exigence: NSO-PYAPI-VM-01
#[tokio::test]
async fn paquet_sans_python_pas_de_vm() {
    let banc = Banc::nouveau("sanspython");
    PaquetTest::new("gabarit")
        .template("t", "x")
        .ecrire(&banc.paquets());
    // Composant Python déclaré mais aucun dossier `python/` : pas de VM non plus.
    PaquetTest::new("sans-dossier")
        .composant(comp_python("app", "sans_dossier.main.App"))
        .ecrire(&banc.paquets());
    let (c, e) = charge(&banc, &[banc.paquets()]).await;
    assert_eq!(statut(&e, "gabarit"), Some(StatutPaquet::Actif));
    assert!(c.definitions_vm().is_empty());
    assert_eq!(paquet(&e, "gabarit").and_then(|p| p.etat.vm.clone()), None);
}

// =============================================================================================
// NED pris en charge et mode des templates
// =============================================================================================

// exigence: NSO-PKG-META-06, NSO-TEMPLATE-NAMESPACE-04, NSO-TEMPLATE-NAMESPACE-05, NSO-TEMPLATE-NAMESPACE-06, NSO-TEMPLATE-NAMESPACE-07
#[tokio::test]
async fn supported_ned_id_filtre_et_mode_relache() {
    let banc = Banc::nouveau("supported");
    let d = banc.paquets();
    let espace_charge = "urn:nos:test:ned-id/ned-charge";
    let espace_absent = "urn:nos:test:ned-id/ned-absent";
    PaquetTest::new("paquet-ned")
        .composant(comp_ned_netconf("ned-charge", espace_charge, "ned-charge"))
        .ecrire(&d);
    PaquetTest::new("sup-absent")
        .template("t", "x")
        .supporte(espace_absent, "ned-absent")
        .ecrire(&d);
    PaquetTest::new("sup-charge")
        .template("t", "x")
        .supporte(espace_charge, "ned-charge")
        .ecrire(&d);
    PaquetTest::new("sup-match")
        .template("t", "x")
        .expression(".*:ned-charge")
        .expression(".*:ned-inconnu")
        .ecrire(&d);
    let c = banc.chargeur();
    c.associer_ned_id(
        IdentiteNed::nouveau(espace_charge, "ned-charge"),
        "profil-c",
    );
    let e = ok(c.charger(&[d]).await);
    assert!(tous_actifs(&e));
    let mode = |n: &str| {
        paquet(&e, n)
            .and_then(|p| p.meta.as_ref())
            .map(|m| m.mode_templates)
    };
    assert_eq!(mode("sup-absent"), Some(ModeChargementTemplates::Relache));
    assert_eq!(mode("sup-charge"), Some(ModeChargementTemplates::Strict));
    assert_eq!(mode("sup-match"), Some(ModeChargementTemplates::Strict));
    let Some(meta) = paquet(&e, "sup-match").and_then(|p| p.meta.as_ref()) else {
        panic!("métadonnées de sup-match absentes");
    };
    assert!(meta.supporte_ned_id(&IdentiteNed::nouveau(espace_charge, "ned-charge")));
    assert!(!meta.supporte_ned_id(&IdentiteNed::nouveau(espace_charge, "autre")));
}

// =============================================================================================
// Répertoire en lecture seule
// =============================================================================================

// exigence: BRIEF-PROD-7
#[tokio::test]
async fn repertoire_en_lecture_seule() {
    let banc = Banc::nouveau("lectureseule");
    app_python("p1", Some("vm1"))
        .template("t", "x")
        .ecrire(&banc.paquets());
    PaquetTest::new("p2")
        .requiert("p1")
        .template("t", "y")
        .ecrire(&banc.paquets());
    lecture_seule(&banc.paquets());
    let avant = instantane(&banc.paquets());
    assert!(!avant.is_empty());
    let (c, e) = charge(&banc, &[banc.paquets()]).await;
    assert!(tous_actifs(&e));
    assert_eq!(noms(&e), ["p1", "p2"]);
    assert_eq!(c.definitions_vm().len(), 1);
    assert_eq!(instantane(&banc.paquets()), avant);
}

// =============================================================================================
// Rechargement
// =============================================================================================

// exigence: NSO-PKG-CHARGEMENT-03, NSO-PKG-CHARGEMENT-04
#[tokio::test]
async fn recharger_ajout() {
    let banc = Banc::nouveau("rajout");
    let d = banc.paquets();
    app_python("p1", Some("vm1")).ecrire(&d);
    PaquetTest::new("p2").template("t", "x").ecrire(&d);
    let (c, ancien) = charge(&banc, std::slice::from_ref(&d)).await;
    PaquetTest::new("p3").template("t", "z").ecrire(&d);
    let rapport = ok(c.recharger(&OptionsRechargement::default()).await);
    assert!(rapport.publie);
    assert_eq!(rapport.ajoutes, ["p3"]);
    assert!(rapport.retires.is_empty());
    assert!(rapport.modifies.is_empty());
    assert_eq!(rapport.inchanges, ["p1", "p2"]);
    assert!(rapport.en_erreur.is_empty());
    assert_eq!(
        rapport
            .resultats
            .iter()
            .map(|r| (r.nom.as_str(), r.ok))
            .collect::<Vec<_>>(),
        [("p1", true), ("p2", true), ("p3", true)]
    );
    assert!(rapport.vm_a_relancer.is_empty());
    assert!(rapport.vm_a_lancer.is_empty());
    assert!(rapport.vm_a_arreter.is_empty());
    let Some(nouveau) = c.ensemble() else {
        panic!("aucun ensemble");
    };
    assert_eq!(noms(&nouveau), ["p1", "p2", "p3"]);
    assert_eq!(noms(&ancien), ["p1", "p2"]);
}

// exigence: NSO-PKG-CHARGEMENT-03
#[tokio::test]
async fn recharger_template_modifie() {
    let banc = Banc::nouveau("rtemplate");
    let d = banc.paquets();
    PaquetTest::new("p1").template("t", "version un").ecrire(&d);
    PaquetTest::new("p2").template("t", "stable").ecrire(&d);
    let (c, ancien) = charge(&banc, std::slice::from_ref(&d)).await;
    PaquetTest::new("p1")
        .template("t", "version deux")
        .ecrire(&d);
    let rapport = ok(c.recharger(&OptionsRechargement::default()).await);
    assert!(rapport.publie);
    assert_eq!(rapport.modifies, ["p1"]);
    assert_eq!(rapport.inchanges, ["p2"]);
    assert!(rapport.ajoutes.is_empty() && rapport.retires.is_empty());
    let Some(nouveau) = c.ensemble() else {
        panic!("aucun ensemble");
    };
    // Un instantané déjà pris n'est pas modifié sur place : c'est un autre ensemble.
    assert!(!Arc::ptr_eq(&ancien, &nouveau));
    assert_eq!(noms(&ancien), noms(&nouveau));
    let Some(tpl) = paquet(&nouveau, "p1")
        .and_then(|p| p.paquet.as_ref())
        .and_then(|q| q.templates().first().cloned())
    else {
        panic!("template de p1 absent");
    };
    assert!(ok(contenu_template(&tpl)).contains("version deux"));
    // Rien n'a changé depuis : aucune modification.
    let encore = ok(c.recharger(&OptionsRechargement::default()).await);
    assert!(encore.modifies.is_empty() && encore.ajoutes.is_empty() && encore.retires.is_empty());
    assert_eq!(encore.inchanges, ["p1", "p2"]);
}

// exigence: NSO-PKG-CHARGEMENT-03
#[tokio::test]
async fn recharger_paquet_invalide_tout_ou_rien() {
    let banc = Banc::nouveau("rinvalide");
    let d = banc.paquets();
    PaquetTest::new("p1").template("t", "x").ecrire(&d);
    PaquetTest::new("p2").ecrire(&d);
    let (c, ancien) = charge(&banc, std::slice::from_ref(&d)).await;
    ok(fs::write(
        d.join("p1/package-meta-data.xml"),
        "<ncs-package><pas-ferme",
    ));
    PaquetTest::new("p3").ecrire(&d);
    let rapport = ok(c.recharger(&OptionsRechargement::default()).await);
    assert!(!rapport.publie);
    let Some(r1) = rapport.resultats.iter().find(|r| r.nom == "p1") else {
        panic!("résultat de p1 absent : {rapport:?}");
    };
    assert!(!r1.ok);
    assert!(r1.erreur.is_some());
    assert!(rapport.en_erreur.iter().any(|(n, _)| n == "p1"));
    let Some(courant) = c.ensemble() else {
        panic!("aucun ensemble");
    };
    assert!(
        Arc::ptr_eq(&ancien, &courant),
        "l'ancien ensemble doit rester"
    );
    assert_eq!(noms(&courant), ["p1", "p2"]);
    assert!(tous_actifs(&courant));
    let etat = c.etat();
    assert_eq!(
        etat.iter().map(|p| p.nom.as_str()).collect::<Vec<_>>(),
        ["p1", "p2"]
    );
    assert!(etat.iter().all(|p| p.statut == StatutPaquet::Actif));
}

// exigence: NSO-PKG-CHARGEMENT-03
#[tokio::test]
async fn recharger_repertoire_disparu_garde_l_ancien_ensemble() {
    let banc = Banc::nouveau("rdisparu");
    let jamais = banc.chargeur();
    let r = jamais.recharger(&OptionsRechargement::default()).await;
    assert!(
        matches!(r, Err(ErreurCompat::PaquetIntrouvable { .. })),
        "{r:?}"
    );
    let d = banc.paquets();
    PaquetTest::new("p1").ecrire(&d);
    PaquetTest::new("p2").ecrire(&d);
    let (c, ancien) = charge(&banc, std::slice::from_ref(&d)).await;
    ok(fs::remove_dir_all(&d));
    let r = c.recharger(&OptionsRechargement::default()).await;
    assert!(
        matches!(r, Err(ErreurCompat::PaquetIntrouvable { .. })),
        "{r:?}"
    );
    let Some(courant) = c.ensemble() else {
        panic!("l'ancien ensemble a disparu");
    };
    assert!(Arc::ptr_eq(&ancien, &courant));
    assert_eq!(c.etat().len(), 2);
    assert!(c.etat().iter().all(|p| p.statut == StatutPaquet::Actif));
    // Le répertoire revient : le rechargement suivant réussit.
    PaquetTest::new("p1").ecrire(&d);
    PaquetTest::new("p2").ecrire(&d);
    let rapport = ok(c.recharger(&OptionsRechargement::default()).await);
    assert!(rapport.publie);
    assert_eq!(rapport.inchanges, ["p1", "p2"]);
}

// exigence: NSO-PKG-CHARGEMENT-06
#[tokio::test]
async fn recharger_retrait_avec_instances_refuse() {
    let banc = Banc::nouveau("rretrait");
    let d = banc.paquets();
    for n in ["p1", "p2", "p3"] {
        PaquetTest::new(n).template("t", "x").ecrire(&d);
    }
    let (c, ancien) = charge(&banc, std::slice::from_ref(&d)).await;
    ok(fs::remove_dir_all(d.join("p2")));
    let mut options = OptionsRechargement::default();
    options
        .instances_par_paquet
        .insert("p2".to_owned(), texte_vec(&["s2", "s1"]));
    let r = c.recharger(&options).await;
    let Err(ErreurCompat::RechargementRefuse {
        raison:
            RaisonRechargement::RetraitAvecInstances {
                paquet,
                total,
                instances,
            },
    }) = r
    else {
        panic!("RetraitAvecInstances attendue, reçu {r:?}");
    };
    assert_eq!(paquet, "p2");
    assert_eq!(total, 2);
    assert_eq!(instances, ["s1", "s2"]);
    let Some(courant) = c.ensemble() else {
        panic!("aucun ensemble");
    };
    assert!(Arc::ptr_eq(&ancien, &courant));
    // La liste est bornée à 10 ; `total` donne le nombre réel.
    let beaucoup: Vec<String> = (1..=15).map(|i| format!("i{i:02}")).collect();
    options
        .instances_par_paquet
        .insert("p2".to_owned(), beaucoup);
    let r = c.recharger(&options).await;
    let Err(ErreurCompat::RechargementRefuse {
        raison:
            RaisonRechargement::RetraitAvecInstances {
                total, instances, ..
            },
    }) = r
    else {
        panic!("RetraitAvecInstances attendue, reçu {r:?}");
    };
    assert_eq!(total, 15);
    assert_eq!(instances.len(), 10);
    assert_eq!(instances[0], "i01");
    // Avec `forcer` : accepté, avec un avertissement.
    options.forcer = true;
    let rapport = ok(c.recharger(&options).await);
    assert!(rapport.publie);
    assert_eq!(rapport.retires, ["p2"]);
    assert!(!rapport.avertissements.is_empty());
    let Some(nouveau) = c.ensemble() else {
        panic!("aucun ensemble");
    };
    assert_eq!(noms(&nouveau), ["p1", "p3"]);
}

// exigence: NSO-PKG-CHARGEMENT-05
// exigence-na: NSO-PKG-CHARGEMENT-08 pas de mise à jour de CDB en J6, un changement de YANG est refusé
// exigence-na: NSO-PKG-CHARGEMENT-09 aucune attente de transactions en J6, un module ajouté n'oblige pas à attendre
#[tokio::test]
async fn recharger_yang_modifie_refuse_en_j6() {
    let banc = Banc::nouveau("ryang");
    let d = banc.paquets();
    PaquetTest::new("p1").ecrire(&d);
    PaquetTest::new("p2").ecrire(&d);
    let (c, ancien) = charge(&banc, std::slice::from_ref(&d)).await;
    PaquetTest::new("p1")
        .yang_extra("leaf y { type string; }")
        .ecrire(&d);
    for forcer in [false, true] {
        let options = OptionsRechargement {
            forcer,
            ..OptionsRechargement::default()
        };
        let r = c.recharger(&options).await;
        let Err(ErreurCompat::RechargementRefuse {
            raison: RaisonRechargement::SchemaModifie { paquet, module },
        }) = r
        else {
            panic!("SchemaModifie attendue (forcer = {forcer}), reçu {r:?}");
        };
        assert_eq!((paquet.as_str(), module.as_str()), ("p1", "m-p1"));
        let Some(courant) = c.ensemble() else {
            panic!("aucun ensemble");
        };
        assert!(Arc::ptr_eq(&ancien, &courant));
    }
    // Le YANG revient au texte d'origine : plus rien à refuser.
    PaquetTest::new("p1").ecrire(&d);
    let rapport = ok(c.recharger(&OptionsRechargement::default()).await);
    assert!(rapport.publie);
    assert!(rapport.modifies.is_empty());
}

// exigence: NSO-PKG-CHARGEMENT-04, NSO-PYAPI-VM-03
#[tokio::test]
async fn recharger_rapport_par_paquet_et_vm_a_relancer() {
    let banc = Banc::nouveau("rvm");
    let d = banc.paquets();
    app_python("a", Some("vm-ab")).ecrire(&d);
    app_python("b", Some("vm-ab")).ecrire(&d);
    app_python("c", Some("vm-c")).ecrire(&d);
    app_python("dd", Some("vm-dd")).ecrire(&d);
    let (c, _ancien) = charge(&banc, std::slice::from_ref(&d)).await;
    // Code Python modifié dans a ; paquet Python ajouté (nouvelle VM) ; dd retiré.
    ok(fs::write(d.join("a/python/a/__init__.py"), "# v2\n"));
    app_python("e", Some("vm-e")).ecrire(&d);
    ok(fs::remove_dir_all(d.join("dd")));
    let rapport = ok(c.recharger(&OptionsRechargement::default()).await);
    assert!(rapport.publie);
    assert_eq!(rapport.modifies, ["a"]);
    assert_eq!(rapport.ajoutes, ["e"]);
    assert_eq!(rapport.retires, ["dd"]);
    assert_eq!(rapport.inchanges, ["b", "c"]);
    assert_eq!(rapport.vm_a_relancer, ["vm-ab"]);
    assert_eq!(rapport.vm_a_lancer, ["vm-e"]);
    assert_eq!(rapport.vm_a_arreter, ["vm-dd"]);
    assert!(
        rapport.resultats.iter().all(|r| r.ok),
        "chaque paquet connu a son vrai/faux : {:?}",
        rapport.resultats
    );
    // Ajout d'un paquet à une VM existante, puis retrait d'un paquet d'une VM qui continue.
    app_python("f", Some("vm-c")).ecrire(&d);
    let r2 = ok(c.recharger(&OptionsRechargement::default()).await);
    assert_eq!(r2.ajoutes, ["f"]);
    assert_eq!(r2.vm_a_relancer, ["vm-c"]);
    assert!(r2.vm_a_lancer.is_empty() && r2.vm_a_arreter.is_empty());
    ok(fs::remove_dir_all(d.join("b")));
    let r3 = ok(c.recharger(&OptionsRechargement::default()).await);
    assert_eq!(r3.retires, ["b"]);
    assert_eq!(r3.vm_a_relancer, ["vm-ab"]);
    assert!(r3.vm_a_arreter.is_empty());
}

// =============================================================================================
// État des paquets
// =============================================================================================

// exigence: NSO-PKG-META-08, NSO-PYAPI-VM-08, NSO-DEVICE-NEDID-02
#[tokio::test]
async fn etat_des_paquets() {
    let banc = Banc::nouveau("etatpaquets");
    let d = banc.paquets();
    app_python("actif", None)
        .version("2.3")
        .composant(comp_ned_netconf("ned-x", ESPACE_NED, "ned-x"))
        .ecrire(&d);
    app_python("avert", Some("vm-avert"))
        .callpoint("multiprocessing")
        .ecrire(&d);
    ok(fs::create_dir_all(d.join("casse")));
    ok(fs::write(
        d.join("casse/package-meta-data.xml"),
        "<ncs-package><pas-ferme",
    ));
    let c = banc.chargeur();
    c.associer_ned_id(IdentiteNed::nouveau(ESPACE_NED, "ned-x"), "profil-x");
    ok(c.charger(std::slice::from_ref(&d)).await);
    let etat: Vec<EtatPaquet> = c.etat();
    assert_eq!(
        etat.iter().map(|p| p.nom.as_str()).collect::<Vec<_>>(),
        ["actif", "avert", "casse"]
    );
    let actif = &etat[0];
    assert_eq!(actif.version, "2.3");
    assert_eq!(actif.statut, StatutPaquet::Actif);
    assert!(actif.erreur.is_none() && actif.avertissements.is_empty());
    assert!(actif.origine.starts_with(&d));
    assert_eq!(actif.vm.as_deref(), Some("actif"));
    assert_eq!(actif.composants.len(), 2);
    let app = &actif.composants[0];
    assert_eq!(app.nom, "app-actif");
    assert_eq!(app.genre.etiquette(), "application-python");
    assert_eq!(app.classe.as_deref(), Some("actif.main.App"));
    assert_eq!(app.statut, StatutComposant::Actif);
    let ned = &actif.composants[1];
    assert_eq!(ned.genre.etiquette(), "ned-netconf");
    assert_eq!(ned.profil.as_deref(), Some("profil-x"));
    assert_eq!(ned.statut, StatutComposant::Actif);
    let avert = &etat[1];
    assert_eq!(avert.statut, StatutPaquet::Actif);
    assert!(!avert.avertissements.is_empty());
    assert_eq!(avert.vm.as_deref(), Some("vm-avert"));
    let casse = &etat[2];
    assert_eq!(casse.statut, StatutPaquet::Erreur);
    assert!(casse.erreur.is_some());
    assert_eq!(casse.version, "");
    assert!(casse.composants.is_empty());
    assert_eq!(casse.vm, None);
}

// =============================================================================================
// Archives
// =============================================================================================

fn paquet_archive() -> PaquetTest {
    PaquetTest::new("mon-paquet")
        .template("t", "modele")
        .composant(comp_python("app", "mon_paquet.main.App"))
        .python("# code\n")
}

// exigence: NSO-PKG-STRUCTURE-03, BRIEF-TECH-14
#[tokio::test]
async fn archive_tar_gz_chargee() {
    let banc = Banc::nouveau("targz");
    let p = paquet_archive();
    let chemin = banc.chemin("archives/mon-paquet-1.0.tar.gz");
    ecrire_archive(&chemin, &entrees_paquet(&p), true);
    let (_c, e) = charge(&banc, std::slice::from_ref(&chemin)).await;
    assert_eq!(noms(&e), ["mon-paquet"]);
    assert!(tous_actifs(&e));
    // Même résultat que le dossier équivalent.
    let banc2 = Banc::nouveau("targz-dossier");
    p.ecrire(&banc2.paquets());
    let (_c2, e2) = charge(&banc2, &[banc2.paquets()]).await;
    assert_eq!(resume(&e), resume(&e2));
    // Extrait sous le répertoire d'état, jamais à côté de l'archive.
    let Some(dossier) = paquet(&e, "mon-paquet")
        .and_then(|p| p.paquet.as_ref())
        .map(|q| canon(q.dossier()))
    else {
        panic!("paquet sans dossier");
    };
    assert!(dossier.starts_with(canon(&banc.etat())), "{dossier:?}");
    assert!(!dossier.starts_with(canon(&banc.chemin("archives"))));
}

// exigence: NSO-PKG-STRUCTURE-03
#[tokio::test]
async fn archive_tar_et_tgz() {
    let banc = Banc::nouveau("tartgz");
    let a = PaquetTest::new("aa").template("t", "a");
    let b = PaquetTest::new("bb").template("t", "b");
    let tar = banc.chemin("archives/aa-1.0.tar");
    let tgz = banc.chemin("archives/bb-1.0.tgz");
    ecrire_archive(&tar, &entrees_paquet(&a), false);
    ecrire_archive(&tgz, &entrees_paquet(&b), true);
    let (_c, e) = charge(&banc, &[tar, tgz]).await;
    assert_eq!(noms(&e), ["aa", "bb"]);
    assert!(tous_actifs(&e));
    let banc2 = Banc::nouveau("tartgz-dossier");
    a.ecrire(&banc2.paquets());
    b.ecrire(&banc2.paquets());
    let (_c2, e2) = charge(&banc2, &[banc2.paquets()]).await;
    assert_eq!(resume(&e), resume(&e2));
}

// exigence: NSO-PKG-STRUCTURE-04, NSO-PKG-VERSION-04
#[tokio::test]
async fn archive_nom_prefixe_version_ncs() {
    let p = paquet_archive();
    let mut resumes = Vec::new();
        let banc = Banc::nouveau("nomarchive");
        let chemin = banc.chemin(&format!("archives/{fichier}"));
        ecrire_archive(&chemin, &entrees_paquet(&p), true);
        let (c, e) = charge(&banc, &[chemin]).await;
        assert_eq!(noms(&e), ["mon-paquet"], "{fichier}");
        assert!(tous_actifs(&e));
        assert_eq!(e.paquets[0].etat.version, "1.0");
        assert!(
            c.etat()[0].avertissements.is_empty(),
            "nom d'archive cohérent : aucun avertissement"
        );
        resumes.push(resume(&e));
    }
    assert_eq!(resumes[0], resumes[1]);
    // Nom de fichier incohérent : le nom vient des métadonnées, avec un avertissement.
    let banc = Banc::nouveau("nomincoherent");
    let chemin = banc.chemin("archives/autre-nom-2.0.tar.gz");
    ecrire_archive(&chemin, &entrees_paquet(&p), true);
    let (c, e) = charge(&banc, &[chemin]).await;
    assert_eq!(noms(&e), ["mon-paquet"]);
    assert_eq!(statut(&e, "mon-paquet"), Some(StatutPaquet::Actif));
    assert!(!c.etat()[0].avertissements.is_empty());
}

// exigence: NSO-PKG-STRUCTURE-03
#[tokio::test]
async fn archive_extraite_dans_le_repertoire_d_etat() {
    // Archive dans un répertoire en lecture seule : rien n'est écrit à côté.
    let banc = Banc::nouveau("extraction");
    let chemin = banc.chemin("ro/mon-paquet-1.0.tar.gz");
    ecrire_archive(&chemin, &entrees_paquet(&paquet_archive()), true);
    lecture_seule(&banc.chemin("ro"));
    let avant = instantane(&banc.chemin("ro"));
    let (_c, e) = charge(&banc, std::slice::from_ref(&chemin)).await;
    assert!(tous_actifs(&e));
    assert_eq!(instantane(&banc.chemin("ro")), avant);
    assert!(
        !tous_les_noms(&banc.etat()).is_empty(),
        "l'extraction est sous le répertoire d'état"
    );
    // Seconde extraction de la même archive : elle remplace la première.
    let banc2 = Banc::nouveau("reextraction");
    let chemin2 = banc2.chemin("archives/mon-paquet-1.0.tar.gz");
    let v1 = paquet_archive().template("ancien", "a");
    ecrire_archive(&chemin2, &entrees_paquet(&v1), true);
    let c = banc2.chargeur();
    ok(c.charger(std::slice::from_ref(&chemin2)).await);
    assert!(tous_les_noms(&banc2.etat()).contains(&"ancien.xml".to_owned()));
    let v2 = paquet_archive().template("nouveau", "b");
    ecrire_archive(&chemin2, &entrees_paquet(&v2), true);
    let e2 = ok(c.charger(&[chemin2]).await);
    let Some(p) = paquet(&e2, "mon-paquet") else {
        panic!("paquet absent");
    };
    let mut templates = noms_templates(p);
    templates.sort();
    assert_eq!(templates, ["nouveau", "t"]);
    let noms_etat = tous_les_noms(&banc2.etat());
    assert!(
        !noms_etat.contains(&"ancien.xml".to_owned()),
        "{noms_etat:?}"
    );
    assert!(
        !noms_etat.iter().any(|n| n.contains(".tmp-")),
        "aucun dossier temporaire ne reste : {noms_etat:?}"
    );
}

/// Entrées d'un paquet valide, auquel le test ajoute une entrée dangereuse.
fn base_valide() -> Vec<Entree> {
    entrees_paquet(&PaquetTest::new("mon-paquet"))
}

// exigence: BRIEF-TEST-7
#[tokio::test]
async fn archive_chemins_dangereux_refuses() {
    let mut banc = Banc::nouveau("hostile");
    let cible = banc.chemin("cible");
    ok(fs::create_dir_all(&cible));
    let absolu = std::env::temp_dir().join(format!(
        "nos-wp611t-abs-{}-{}",
        std::process::id(),
        COMPTEUR.fetch_add(1, Ordering::SeqCst)
    ));
    banc.externes.push(absolu.clone());
    let chemin_absolu = format!("{}/evil-abs", absolu.display());
    let cible_texte = cible.display().to_string();
    let mut cas: Vec<(&str, Vec<Entree>)> = Vec::new();
    let mut ajoute = |nom: &'static str, extra: Vec<Entree>| {
        let mut e = base_valide();
        e.extend(extra);
        cas.push((nom, e));
    };
    ajoute(
        "parent",
        vec![entree_fichier("../evil-parent", b"x".to_vec())],
    );
    ajoute(
        "parent-profond",
        vec![entree_fichier(
            "mon-paquet/../../evil-profond",
            b"x".to_vec(),
        )],
    );
    ajoute(
        "absolu",
        vec![entree_fichier(&chemin_absolu, b"x".to_vec())],
    );
    ajoute(
        "lien-etc",
        vec![(
            en_tete(
                "mon-paquet/lien",
                EntryType::Symlink,
                0o777,
                0,
                Some("/etc"),
            ),
            Vec::new(),
        )],
    );
    ajoute(
        "lien-puis-fichier",
        vec![
            (
                en_tete(
                    "mon-paquet/lien",
                    EntryType::Symlink,
                    0o777,
                    0,
                    Some(&cible_texte),
                ),
                Vec::new(),
            ),
            entree_fichier("mon-paquet/lien/pwned", b"x".to_vec()),
        ],
    );
    ajoute(
        "lien-physique",
        vec![(
            en_tete(
                "mon-paquet/copie",
                EntryType::Link,
                0o644,
                0,
                Some("mon-paquet/package-meta-data.xml"),
            ),
            Vec::new(),
        )],
    );
    ajoute(
        "tube",
        vec![(
            en_tete("mon-paquet/tube", EntryType::Fifo, 0o644, 0, None),
            Vec::new(),
        )],
    );
    ajoute(
        "peripherique-caractere",
        vec![(
            en_tete("mon-paquet/dev", EntryType::Char, 0o644, 0, None),
            Vec::new(),
        )],
    );
    ajoute(
        "peripherique-bloc",
        vec![(
            en_tete("mon-paquet/blk", EntryType::Block, 0o644, 0, None),
            Vec::new(),
        )],
    );
    ajoute(
        "setuid",
        vec![(
            en_tete("mon-paquet/suid", EntryType::Regular, 0o4755, 1, None),
            b"x".to_vec(),
        )],
    );
    ajoute(
        "setgid",
        vec![(
            en_tete("mon-paquet/sgid", EntryType::Regular, 0o2755, 1, None),
            b"x".to_vec(),
        )],
    );
    ajoute(
        "sticky",
        vec![(
            en_tete("mon-paquet/stk/", EntryType::Directory, 0o1755, 0, None),
            Vec::new(),
        )],
    );
    ajoute(
        "double",
        vec![
            entree_fichier("mon-paquet/dbl.txt", b"un".to_vec()),
            entree_fichier("mon-paquet/dbl.txt", b"deux".to_vec()),
        ],
    );
    let mut refuses = 0;
    for (i, (nom, entrees)) in cas.iter().enumerate() {
        let chemin = banc.chemin(&format!("archives/{i}-mon-paquet-1.0.tar.gz"));
        ecrire_archive(&chemin, entrees, true);
        let mut config = banc.config();
        config.repertoire_etat = banc.chemin(&format!("etat-{i}"));
        let c = Chargeur::nouveau(config);
        let r = c.charger(&[chemin]).await;
        assert!(
            matches!(r, Err(ErreurCompat::ArchiveInvalide { .. })),
            "cas {nom} : ArchiveInvalide attendue, reçu {r:?}"
        );
        assert!(c.ensemble().is_none(), "cas {nom} : rien n'est publié");
        refuses += 1;
    }
    assert_eq!(refuses, 13);
    // Rien n'a été créé hors des répertoires d'extraction.
    let noms_banc = tous_les_noms(&banc.racine);
    for interdit in ["evil-parent", "evil-profond", "pwned", "evil-abs"] {
        assert!(
            !noms_banc.iter().any(|n| n == interdit),
            "{interdit} a été créé"
        );
    }
    assert!(!absolu.join("evil-abs").exists());
    assert!(!cible.join("pwned").exists());
    // Une archive hostile est écartée seule quand un autre chemin est valide.
    PaquetTest::new("valide").ecrire(&banc.paquets());
    let mixte = banc.chemin("archives/0-mon-paquet-1.0.tar.gz");
    let mut config = banc.config();
    config.repertoire_etat = banc.chemin("etat-mixte");
    let c = Chargeur::nouveau(config);
    let e = ok(c.charger(&[banc.paquets(), mixte]).await);
    assert_eq!(noms(&e), ["valide"]);
}

// exigence: BRIEF-TEST-7
#[tokio::test]
async fn archive_bombe_de_decompression_refusee() {
    let banc = Banc::nouveau("bombe");
    let zeros = |n: usize| vec![0u8; n];
    let sans_ratio = LimitesArchive {
        rapport_compression_max: u32::MAX,
        ..LimitesArchive::default()
    };
    let mut cas: Vec<(&str, LimitesArchive, Vec<Entree>)> = Vec::new();
    let mut gros = base_valide();
    gros.push(entree_fichier("mon-paquet/gros.bin", zeros(1 << 20)));
    cas.push((
        "taille-totale",
        LimitesArchive {
            taille_totale_max: 64 * 1024,
            ..sans_ratio.clone()
        },
        gros.clone(),
    ));
    cas.push((
        "taille-fichier",
        LimitesArchive {
            taille_fichier_max: 64 * 1024,
            ..sans_ratio.clone()
        },
        gros,
    ));
    let mut nombreux = base_valide();
    for i in 0..100 {
        nombreux.push(entree_fichier(
            &format!("mon-paquet/f/{i}.txt"),
            b"x".to_vec(),
        ));
    }
    cas.push((
        "nombre-de-fichiers",
        LimitesArchive {
            fichiers_max: 20,
            ..sans_ratio.clone()
        },
        nombreux,
    ));
    let mut ratio = base_valide();
    ratio.push(entree_fichier("mon-paquet/zeros.bin", zeros(4 << 20)));
    cas.push(("rapport-de-compression", LimitesArchive::default(), ratio));
    let mut annonce = base_valide();
    annonce.push((
        en_tete(
            "mon-paquet/annonce.bin",
            EntryType::Regular,
            0o644,
            6u64 << 30,
            None,
        ),
        Vec::new(),
    ));
    cas.push(("taille-annoncee", LimitesArchive::default(), annonce));
    let mut profond = base_valide();
    let chemin_profond = format!("mon-paquet/{}x.txt", "a/".repeat(40));
    profond.push(entree_fichier(&chemin_profond, b"x".to_vec()));
    cas.push(("profondeur", sans_ratio, profond));
    for (i, (nom, limites, entrees)) in cas.iter().enumerate() {
        let chemin = banc.chemin(&format!("archives/{i}-mon-paquet-1.0.tar.gz"));
        ecrire_archive(&chemin, entrees, true);
        let mut config = banc.config();
        config.repertoire_etat = banc.chemin(&format!("etat-{i}"));
        config.limites_archive = limites.clone();
        let etat = config.repertoire_etat.clone();
        let c = Chargeur::nouveau(config);
        let debut = Instant::now();
        let r = c.charger(&[chemin]).await;
        let duree = debut.elapsed();
        assert!(
            matches!(
                r,
                Err(ErreurCompat::ArchiveInvalide { .. } | ErreurCompat::LimiteDepassee { .. })
            ),
            "cas {nom} : refus attendu, reçu {r:?}"
        );
        assert!(
            duree < Duration::from_secs(5),
            "cas {nom} : refus trop lent ({duree:?})"
        );
        let restes = tous_les_noms(&etat.join("paquets"));
        assert!(
            restes.is_empty(),
            "cas {nom} : extraction à moitié publiée {restes:?}"
        );
    }
}

// =============================================================================================
// Propriété : l'ordre de chargement respecte les dépendances
// =============================================================================================

/// Écrit le graphe dans un banc neuf (dans l'ordre ou à l'envers) et rend (nom, statut) dans
/// l'ordre de l'ensemble.
fn charger_graphe(n: usize, deps: &[Vec<usize>], inverse: bool) -> Vec<(String, StatutPaquet)> {
    let banc = Banc::nouveau("graphe");
    let mut indices: Vec<usize> = (0..n).collect();
    if inverse {
        indices.reverse();
    }
    for i in indices {
        let mut p = PaquetTest::new(&format!("p{i}"));
        for d in &deps[i] {
            p = p.requiert(&format!("p{d}"));
        }
        p.ecrire(&banc.paquets());
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return Vec::new();
    };
    rt.block_on(async {
        let c = banc.chargeur();
        match c.charger(&[banc.paquets()]).await {
            Ok(e) => e
                .paquets
                .iter()
                .map(|p| (p.etat.nom.clone(), p.etat.statut))
                .collect(),
            Err(_) => Vec::new(),
        }
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 16, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: NSO-PKG-META-07, BRIEF-TEST-1
    #[test]
    fn prop_ordre_de_chargement_respecte_les_dependances(
        n in 1usize..=8,
        alea in prop::collection::vec(0u8..100, 64),
    ) {
        let mut deps: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, liste) in deps.iter_mut().enumerate() {
            for j in 0..n {
                let tirage = alea[i * 8 + j];
                if (i != j && tirage < 14) || (i == j && tirage < 4) {
                    liste.push(j);
                }
            }
        }
        // Accessibilité (Floyd-Warshall) : un paquet est en cycle s'il s'atteint lui-même.
        let mut acces = vec![vec![false; n]; n];
        for (i, liste) in deps.iter().enumerate() {
            for &j in liste {
                acces[i][j] = true;
            }
        }
        for k in 0..n {
            for i in 0..n {
                for j in 0..n {
                    if acces[i][k] && acces[k][j] {
                        acces[i][j] = true;
                    }
                }
            }
        }
        let en_cycle: Vec<bool> = (0..n).map(|i| acces[i][i]).collect();
        let touche: Vec<bool> = (0..n)
            .map(|i| en_cycle[i] || (0..n).any(|j| acces[i][j] && en_cycle[j]))
            .collect();

        let direct = charger_graphe(n, &deps, false);
        let inverse = charger_graphe(n, &deps, true);
        prop_assert_eq!(direct.len(), n);
        // Ordre identique pour deux entrées permutées.
        prop_assert_eq!(&direct, &inverse);
        let position = |nom: &str| direct.iter().position(|(m, _)| m == nom);
        for i in 0..n {
            let nom = format!("p{i}");
            let statut_i = direct.iter().find(|(m, _)| *m == nom).map(|(_, s)| *s);
            if en_cycle[i] {
                prop_assert_eq!(statut_i, Some(StatutPaquet::Erreur), "{} est en cycle", nom);
            }
            if !touche[i] {
                prop_assert_eq!(statut_i, Some(StatutPaquet::Actif), "{} n'a rien à voir avec un cycle", nom);
            }
            if statut_i == Some(StatutPaquet::Actif) {
                for &j in &deps[i] {
                    let dep = format!("p{j}");
                    let dep_actif = direct.iter().any(|(m, s)| *m == dep && *s == StatutPaquet::Actif);
                    if dep_actif {
                        prop_assert!(
                            position(&dep) < position(&nom),
                            "{} doit venir après {}", nom, dep
                        );
                    }
                }
            }
        }
    }
}
