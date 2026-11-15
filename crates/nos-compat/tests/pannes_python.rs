//! Tests verrouillés de WP612T : supervision du processus Python, une panne par test.
//!
//! Contrat : proposition WP601 § 6 (`agentwork/propositions/contrats/WP601-contrat-j6-compat.md`). Pour chaque
//! panne, en plus du résultat propre, le test vérifie que le serveur répond toujours (un `create` sur une VM
//! témoin réussit) et que la mémoire du serveur reste bornée (`VmRSS` de `/proc/self/status` avant et après).
//! Les VM de test sont des scripts Python écrits par les tests (talons `ncs._proto` seulement) ; les signaux
//! sont envoyés par le script lui-même. Le banc (script, capture du journal, espion) est le même que celui de
//! `python_pont.rs`, recopié ici car chaque fichier de tests est autonome.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nos_compat::erreurs::ErreurCompat;
use nos_compat::meta_paquet::ModeleRappel;
use nos_compat::python_pont::{
    ConfigPont, DefinitionVm, ErreurVm, EtatVm, IdVm, PontPython, StatutVm,
};
use nos_services::erreurs::ErreurService;
use nos_services::servicepoint::{
    AccesTransactionService, ContexteRappel, DescriptionNoeud, ErreurRappelExterne, FuturRappel,
    GenreNoeud, LotCles, ParametresTemplate, Proprietes, ResultatRappel,
};

// ================================================================== script de la VM de test

/// VM de test : parle au pont par les talons gRPC de `ncs._proto` ; aucun code NSO. Arguments : le fichier
/// de notes, puis des options `clé=valeur` (`clé@<n>=valeur` : seulement pour le n-ième lancement, à partir
/// de 0). Le comportement d'un `create` vient de l'option `create`, ou du chemin du service `/m-<mode>/...`.
const SCRIPT_VM: &str = r##"# VM de test de WP612T, ecrite par les tests (jamais livree).
import os
import queue
import signal
import subprocess
import sys
import threading
import time

NOTES = sys.argv[1]
OPTS = {}
for _a in sys.argv[2:]:
    _k, _s, _v = _a.partition("=")
    OPTS[_k] = _v

_VERROU = threading.Lock()


def _esc(valeur):
    s = str(valeur)
    return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def noter(cle, *valeurs):
    ligne = ("\t".join([_esc(cle)] + [_esc(v) for v in valeurs]) + "\n").encode("utf-8", "replace")
    with _VERROU:
        fd = os.open(NOTES, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, ligne)
        finally:
            os.close(fd)


def _lancements():
    try:
        with open(NOTES, encoding="utf-8") as f:
            return sum(1 for l in f if l.startswith("pid\t"))
    except OSError:
        return 0


LANCEMENT = _lancements()


def opt(nom, defaut=""):
    return OPTS.get("%s@%d" % (nom, LANCEMENT), OPTS.get(nom, defaut))


def dormir_toujours():
    while True:
        time.sleep(1)


noter("pid", os.getpid(), LANCEMENT, "%.3f" % time.time())
noter("env", *sorted(os.environ.keys()))
for _k in sorted(os.environ.keys()):
    noter("envval", _k, os.environ[_k])
noter("cwd", os.getcwd())

_PARENT = os.getppid()


def _surveiller_parent():
    while True:
        time.sleep(0.5)
        if os.getppid() != _PARENT:
            os._exit(0)


threading.Thread(target=_surveiller_parent, daemon=True).start()

for _i in range(int(opt("enfants", "0"))):
    _p = subprocess.Popen([sys.executable, "-c", "import time\nwhile True:\n    time.sleep(1)\n"])
    noter("enfant", _p.pid)

if opt("demarrage") == "crash":
    os._exit(1)
if opt("demarrage") == "muet":
    dormir_toujours()

import grpc
from ncs._proto import pont_python_pb2 as pb
from ncs._proto import pont_python_pb2_grpc as pbg

ADRESSE = os.environ.get("NOS_PONT_ADRESSE", "")
CIBLE = ADRESSE if ADRESSE.startswith("unix:") else "unix:" + ADRESSE
CHEMIN_SOCKET = ADRESSE[len("unix:"):] if ADRESSE.startswith("unix:") else ADRESSE
while CHEMIN_SOCKET.startswith("//"):
    CHEMIN_SOCKET = CHEMIN_SOCKET[1:]
JETON = os.environ.get("NOS_PONT_JETON", "")
VM = os.environ.get("NOS_VM_NOM", "")
META = (("nos-jeton", JETON),)
noter("adresse", CHEMIN_SOCKET)

canal = grpc.insecure_channel(
    CIBLE,
    options=[
        ("grpc.default_authority", "localhost"),
        ("grpc.max_send_message_length", 64 << 20),
        ("grpc.max_receive_message_length", 64 << 20),
    ],
)
stub = pbg.ServeurStub(canal)


def ctx(tx=0, tp=""):
    return pb.Contexte(vm=VM, transaction=tx, traceparent=tp)


def appeler(nom, demande, delai=60):
    try:
        r = getattr(stub, nom)(demande, metadata=META, timeout=delai)
    except grpc.RpcError as e:
        return None, "grpc:" + e.code().name
    if "erreur" in r.DESCRIPTOR.fields_by_name:
        return r, str(r.erreur.code)
    return r, "0"


_rep, _code = appeler(
    "Bonjour",
    pb.BonjourDemande(
        version_protocole=int(opt("version", "1")),
        vm=VM,
        paquets=[p for p in opt("paquets").split(",") if p],
    ),
    delai=30,
)
if _rep is None:
    noter("bonjour", _code)
    dormir_toujours()
noter(
    "bonjour", _code, _rep.delai_nouvelle_session_ms, _rep.delai_requete_ms, _rep.delai_arret_ms,
    _rep.rappels_simultanes_max, _rep.modele_rappel_demande, _rep.modele_rappel_effectif,
    _rep.taille_max_ligne_journal, _rep.delai_ouverture_flux_ms, _rep.periode_surveillance_parent_ms,
    _rep.version_ncs_emulee,
)
for _c in _rep.composants:
    noter("composant", _c.paquet, _c.composant, _c.classe, _c.phase_demarrage)
if _code != "0":
    dormir_toujours()
if opt("apres_bonjour") == "crash":
    time.sleep(0.3)
    os._exit(1)

for _spec in [s for s in opt("points", "pt-%s:paquet.Service:0:0" % VM).split(";") if s]:
    _point, _classe, _pre, _post = _spec.split(":")
    _r, _c = appeler(
        "EnregistrerPoint",
        pb.EnregistrerPointDemande(
            contexte=ctx(), point=_point, classe=_classe,
            pre_modification=(_pre == "1"), post_modification=(_post == "1"),
        ),
    )
    noter("point", _point, _c)

_STATUTS = {"ok": pb.STATUT_COMPOSANT_DEMARRE, "echec": pb.STATUT_COMPOSANT_EN_ECHEC}
for _spec in [s for s in opt("composants").split(";") if s]:
    _paquet, _composant, _classe, _statut = _spec.split(":")
    _d = pb.EtatComposantDemande(
        contexte=ctx(), paquet=_paquet, composant=_composant, classe=_classe, statut=_STATUTS[_statut]
    )
    if _statut == "echec":
        _d.derniere_erreur.CopyFrom(pb.ErreurPont(
            code=pb.CODE_ERREUR_EXCEPTION, classe="RuntimeError", message="setup a echoue",
            trace='Traceback (most recent call last):\n  File "main.py", line 2, in setup\nRuntimeError: setup a echoue',
        ))
    _r, _c = appeler("EtatComposant", _d)
    noter("etat_composant", _composant, _c)

if opt("session") == "1":
    _t0 = time.time()
    _r, _c = appeler(
        "OuvrirSession",
        pb.OuvrirSessionDemande(contexte=ctx(), utilisateur="admin", nom_contexte="system", groupes=["admin"]),
    )
    noter("session", _c, _r.session if _r is not None else 0, int((time.time() - _t0) * 1000))

ENVOI = queue.Queue()
FIN = object()
RESTER = [False]
EN_VOL = [0]
VERROU_VOL = threading.Lock()


def _requetes():
    yield pb.MessageVm(ouverture=pb.OuvertureFlux(vm=VM)).SerializeToString()
    while True:
        m = ENVOI.get()
        if m is FIN:
            return
        yield m


def repondre_ok(idd, props):
    ENVOI.put(pb.MessageVm(reponse=pb.ReponseRappel(
        id_demande=idd,
        succes=pb.SuccesRappel(proprietes=[pb.Propriete(nom=n, valeur=v) for n, v in props]),
    )).SerializeToString())


def repondre_erreur(idd, classe, message, trace):
    ENVOI.put(pb.MessageVm(reponse=pb.ReponseRappel(
        id_demande=idd,
        erreur=pb.ErreurPont(code=pb.CODE_ERREUR_EXCEPTION, classe=classe, message=message, trace=trace),
    )).SerializeToString())


def appels(idd, d, tx, tp):
    r, c = appeler("OuvrirSession", pb.OuvrirSessionDemande(contexte=ctx(0, tp), utilisateur="admin", nom_contexte="system"))
    session = r.session if r is not None else 0
    noter("session", c, session)
    r, c = appeler(
        "OuvrirTransaction",
        pb.OuvrirTransactionDemande(contexte=ctx(tx, tp), session=session, rattachee_a=tx, mode=pb.MODE_ECRITURE),
    )
    t = r.transaction if (r is not None and r.transaction != 0) else tx
    noter("attache", c, t)
    r, c = appeler("Lire", pb.LireDemande(contexte=ctx(t, tp), chemin="/ex:l"))
    noter("lire", c, r.present if r is not None else "", r.valeur if r is not None else "")
    _r, c = appeler("Ecrire", pb.EcrireDemande(contexte=ctx(t, tp), chemin="/ex:w", valeur="9"))
    noter("ecrire", c)
    r, c = appeler("Existe", pb.ExisteDemande(contexte=ctx(t, tp), chemin="/ex:e"))
    noter("existe", c, r.existe if r is not None else "")
    r, c = appeler("ListerCles", pb.ListerClesDemande(contexte=ctx(t, tp), chemin="/ex:liste", taille_lot=10))
    noter("cles", c, r.suite if r is not None else "", *(["|".join(k.valeurs) for k in r.cles] if r is not None else []))
    r, c = appeler("Schema", pb.SchemaDemande(contexte=ctx(t, tp), chemin="/ex:liste"))
    noter("schema", c, r.noeud.nom if r is not None else "", r.noeud.genre if r is not None else "",
          *(list(r.noeud.cles) if r is not None else []))
    _r, c = appeler(
        "AppliquerTemplate",
        pb.AppliquerTemplateDemande(contexte=ctx(t, tp), nom="tpl-1", variables=[pb.Propriete(nom="V", valeur="'x'")], drapeaux=3),
    )
    noter("template", c)
    _r, c = appeler(
        "Journal",
        pb.JournalDemande(contexte=ctx(t, tp), niveau=pb.NIVEAU_INFO, composant="paquet-appels", message="journal-pendant-create"),
    )
    noter("journal", c)
    _r, c = appeler("Lire", pb.LireDemande(contexte=ctx(tx + 7777, tp), chemin="/ex:interdit"))
    noter("tx_faux", c)
    _r, c = appeler("FermerTransaction", pb.FermerTransactionDemande(contexte=ctx(t, tp)))
    noter("fermer_tx", c)
    repondre_ok(idd, [("fini", "oui")])
    time.sleep(0.5)
    _r, c = appeler("Lire", pb.LireDemande(contexte=ctx(tx, tp), chemin="/ex:apres"))
    noter("tx_finie", c)


def traiter(msg):
    idd = msg.id_demande
    if msg.WhichOneof("corps") != "create":
        repondre_ok(idd, [])
        return
    d = msg.create
    tx = d.contexte.transaction
    tp = d.contexte.traceparent
    champs = []
    for p in d.proprietes:
        champs += [p.nom, p.valeur]
    noter("create", idd, d.point, d.chemin_service, tx, tp, d.delai_ms, *champs)
    mode = opt("create", "ok")
    if d.chemin_service.startswith("/m-"):
        mode = d.chemin_service[3:].split("/")[0]
    entree = [(p.nom, p.valeur) for p in d.proprietes]
    if mode == "ok":
        repondre_ok(idd, entree + [("vm", VM), ("chemin", d.chemin_service)])
    elif mode == "ecritures":
        _r, c1 = appeler("Ecrire", pb.EcrireDemande(contexte=ctx(tx, tp), chemin="/ex:a{1}/b", valeur="un"))
        _r, c2 = appeler("Ecrire", pb.EcrireDemande(contexte=ctx(tx, tp), chemin="/ex:a{1}/c", valeur="deux"))
        noter("ecritures", c1, c2)
        repondre_ok(idd, [("cle-1", "valeur 1"), ("cle-2", "\u00e9=2"), ("vide", "")])
    elif mode == "appels":
        appels(idd, d, tx, tp)
    elif mode == "paralleles":
        with VERROU_VOL:
            EN_VOL[0] += 1
            noter("en_vol", EN_VOL[0])
        time.sleep(0.15)
        _r, c = appeler("Ecrire", pb.EcrireDemande(contexte=ctx(tx, tp), chemin="/r", valeur=d.chemin_service))
        with VERROU_VOL:
            EN_VOL[0] -= 1
        repondre_ok(idd, entree + [("chemin", d.chemin_service), ("ecrire", c)])
    elif mode == "exception":
        repondre_erreur(
            idd, "ValueError\x1b[0m", "valeur refusee \x1b[31m\x00\r\n" + "m" * 3000,
            'Traceback (most recent call last):\n  File "svc.py", line 3, in cb_create\n\x1b[1m' + "t" * 10000,
        )
    elif mode == "exit3":
        os._exit(3)
    elif mode == "kill":
        os.kill(os.getpid(), signal.SIGKILL)
    elif mode == "abort":
        os.abort()
    elif mode == "boucle":
        while True:
            pass
    elif mode == "lent":
        time.sleep(25)
        repondre_ok(idd, entree)
    elif mode == "lire_lent":
        _r, c = appeler("Lire", pb.LireDemande(contexte=ctx(tx, tp), chemin="/ex:lent"))
        noter("lire_lent", c)
        time.sleep(60)
    elif mode == "memoire":
        blocs = []
        total = 0
        try:
            while total < (768 << 20):
                blocs.append(bytearray(16 << 20))
                total += 16 << 20
        except MemoryError:
            blocs = None
            noter("memoire_erreur", total >> 20)
            repondre_erreur(idd, "MemoryError", "allocation refusee", "")
            return
        blocs = None
        noter("memoire_sans_limite", total >> 20)
        repondre_ok(idd, [])
    elif mode == "id_inconnu":
        repondre_ok(idd + 100000, [])
    elif mode == "double":
        repondre_ok(idd, [])
        time.sleep(0.2)
        repondre_ok(idd, [])
    elif mode == "octets":
        ENVOI.put(b"\x12\xff\xff\xff\xff\x07\x08\x01")
    elif mode == "enorme":
        repondre_ok(idd, [("gros", "x" * (2 << 20))])
    elif mode == "couper":
        RESTER[0] = True
        ENVOI.put(FIN)
        time.sleep(0.3)
        APPEL.cancel()
    else:
        repondre_erreur(idd, "ValueError", "mode inconnu " + mode, "")


def traiter_arret(msg):
    noter("arret", msg.id_demande, msg.arret.delai_ms)
    if opt("arret") == "ignorer":
        return

    def _fin():
        time.sleep(int(opt("arret_ms", "0")) / 1000.0)
        noter("fin_propre")
        os._exit(0)

    threading.Thread(target=_fin, daemon=True).start()


def sortie_journal():
    print("STDOUT-COURTE-MARQUE", flush=True)
    print("JETON-AFFICHE=" + JETON, flush=True)
    sys.stderr.write("STDERR-LONGUE-" + "x" * 5000 + "\n")
    sys.stderr.flush()
    appeler("Journal", pb.JournalDemande(contexte=ctx(), niveau=pb.NIVEAU_AVERTISSEMENT, composant="paquet-journal", message="JOURNAL-RPC-MARQUE"))
    appeler("Journal", pb.JournalDemande(contexte=ctx(), niveau=pb.NIVEAU_INFO, composant="paquet-journal", message="JOURNAL-LONG-" + "y" * 5000))
    appeler("Journal", pb.JournalDemande(contexte=ctx(), niveau=pb.NIVEAU_INFO, composant="paquet-journal", message="CTL-\x1b[31m\x00\r-MARQUE"))
    time.sleep(1.5)
    sys.stdout.write("".join("RAFALE-%d\n" % i for i in range(2000)))
    sys.stdout.flush()
    noter("journal_fini")


def sortie_inonder():
    print("LONGUE-AVANT-" + "z" * 5000, flush=True)
    time.sleep(1.2)
    bloc = (("F" * 999) + "\n").encode() * 1024

    def _out():
        sys.stdout.buffer.write(b"G" * (20 << 20))
        sys.stdout.buffer.write(b"\n")
        for _ in range(80):
            sys.stdout.buffer.write(bloc)
        sys.stdout.buffer.flush()

    def _err():
        for _ in range(100):
            sys.stderr.buffer.write(bloc)
        sys.stderr.buffer.flush()

    t1 = threading.Thread(target=_out)
    t2 = threading.Thread(target=_err)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    noter("inondation_finie")


_flux = canal.stream_stream(
    "/nos.pont.v1.Serveur/Rappels",
    request_serializer=lambda b: b,
    response_deserializer=pb.MessageServeur.FromString,
)
APPEL = _flux(_requetes(), metadata=META)
noter("flux_ouvert")
if opt("sortie") == "journal":
    threading.Thread(target=sortie_journal, daemon=True).start()
elif opt("sortie") == "inonder":
    threading.Thread(target=sortie_inonder, daemon=True).start()
try:
    for _msg in APPEL:
        if _msg.WhichOneof("corps") == "arret":
            traiter_arret(_msg)
        else:
            threading.Thread(target=traiter, args=(_msg,), daemon=True).start()
except grpc.RpcError as _e:
    noter("flux_erreur", _e.code().name)
noter("flux_ferme")
if RESTER[0]:
    dormir_toujours()
os._exit(0)
"##;

// ================================================================== environnement Python

/// Le Python des tests : programme absolu et dossiers à mettre dans `chemins_python_pont`.
struct EnvPython {
    programme: String,
    chemins: Vec<PathBuf>,
}

/// Trouve `python3` avec `grpcio` et `protobuf` ; échoue avec un message explicite sinon (jamais d'`ignore`).
fn env_python() -> &'static EnvPython {
    static E: OnceLock<EnvPython> = OnceLock::new();
    E.get_or_init(|| {
        let code = "import sys, os, site, grpc, google.protobuf\n\
                    print(sys.executable)\n\
                    print(os.path.dirname(os.path.dirname(os.path.abspath(grpc.__file__))))\n\
                    print(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(google.protobuf.__file__)))))\n\
                    print(site.getusersitepackages())\n";
        let sortie = std::process::Command::new("python3")
            .args(["-c", code])
            .output()
            .unwrap_or_else(|e| {
                panic!("python3 est requis par les tests du pont (environnement de test documenté) : {e}")
            });
        assert!(
            sortie.status.success(),
            "python3 doit pouvoir importer grpcio et protobuf (action humaine : pip install --user grpcio protobuf) : {}",
            String::from_utf8_lossy(&sortie.stderr)
        );
        let texte = String::from_utf8_lossy(&sortie.stdout).into_owned();
        let lignes: Vec<&str> = texte.lines().map(str::trim).collect();
        assert!(lignes.len() >= 4, "sortie inattendue de python3 : {texte}");
        let mut chemins = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("python")];
        for l in &lignes[1..] {
            let p = PathBuf::from(l);
            if p.is_absolute() && p.is_dir() && !l.contains(':') && !chemins.contains(&p) {
                chemins.push(p);
            }
        }
        EnvPython {
            programme: lignes[0].to_owned(),
            chemins,
        }
    })
}

// ================================================================== capture du journal du serveur

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

const CAPTURE_MAX: usize = 64 << 20;

impl Write for Capture {
    fn write(&mut self, tampon: &[u8]) -> std::io::Result<usize> {
        let texte = String::from_utf8_lossy(tampon);
        let bruit = [
            " h2::",
            " hyper",
            " tonic::",
            " tower",
            " mio::",
            " tokio_util",
        ]
        .iter()
        .any(|b| texte.contains(b));
        if !bruit
            && let Ok(mut v) = self.0.lock()
            && v.len() + tampon.len() <= CAPTURE_MAX
        {
            v.extend_from_slice(tampon);
        }
        Ok(tampon.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;

    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

/// Abonné global (une fois par processus) : le pont journalise depuis ses propres tâches.
fn capture() -> &'static Capture {
    static C: OnceLock<Capture> = OnceLock::new();
    C.get_or_init(|| {
        let c = Capture::default();
        let abonne = tracing_subscriber::fmt()
            .with_writer(c.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        let _ = tracing::subscriber::set_global_default(abonne);
        c
    })
}

fn journal() -> String {
    let octets = capture().0.lock().map(|t| t.clone()).unwrap_or_default();
    String::from_utf8_lossy(&octets).into_owned()
}

// ================================================================== dossier temporaire et banc

struct Dossier(PathBuf);

impl Dossier {
    fn nouveau(etiquette: &str) -> Dossier {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("nos612-{}-{n}-{etiquette}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p)
            .unwrap_or_else(|e| panic!("dossier temporaire {} : {e}", p.display()));
        Dossier(p)
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.0.join("etat"), fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Banc {
    dossier: Dossier,
    script: PathBuf,
}

impl Banc {
    fn nouveau(etiquette: &str) -> Banc {
        let _ = env_python();
        let _ = capture();
        let dossier = Dossier::nouveau(etiquette);
        let script = dossier.0.join("vm_test.py");
        fs::write(&script, SCRIPT_VM).unwrap_or_else(|e| panic!("écriture du script : {e}"));
        fs::create_dir_all(dossier.0.join("etat"))
            .unwrap_or_else(|e| panic!("dossier d'état : {e}"));
        Banc { dossier, script }
    }

    fn racine(&self) -> &Path {
        &self.dossier.0
    }

    /// Réglages courts pour les tests (jamais les défauts).
    fn config(&self) -> ConfigPont {
        let py = env_python();
        ConfigPont {
            repertoire_etat: self.racine().join("etat"),
            programme_python: py.programme.clone(),
            version_ncs_emulee: "6.1.21".to_owned(),
            delai_connexion: Duration::from_secs(10),
            delai_nouvelle_session: Duration::from_secs(10),
            delai_requete: Duration::from_secs(20),
            delai_action: Duration::from_secs(20),
            delai_arret: Duration::from_secs(1),
            delai_ouverture_flux: Duration::from_secs(15),
            periode_surveillance_parent: Duration::from_secs(1),
            attente_relance_initiale: Duration::from_millis(50),
            attente_relance_max: Duration::from_millis(400),
            echecs_avant_en_echec: 5,
            memoire_max_mio: None,
            chemins_python_pont: py.chemins.clone(),
            rappels_simultanes_max: 8,
            taille_max_message: 4 << 20,
            taille_max_ligne_journal: 1024,
            debit_journal_max: 200,
        }
    }

    fn fichier_notes(&self, vm: &str) -> PathBuf {
        self.racine().join(format!("notes-{vm}.txt"))
    }

    /// Une VM de test : paquet `paquet-<vm>`, point `pt-<vm>` (sauf option `points`).
    fn definition(&self, vm: &str, options: &[&str]) -> DefinitionVm {
        self.definition_paquets(vm, &[&format!("paquet-{vm}")], options)
    }

    fn definition_paquets(&self, vm: &str, paquets: &[&str], options: &[&str]) -> DefinitionVm {
        let py = env_python();
        let mut commande = vec![
            py.programme.clone(),
            "-B".to_owned(),
            self.script.display().to_string(),
            self.fichier_notes(vm).display().to_string(),
            format!("paquets={}", paquets.join(",")),
        ];
        commande.extend(options.iter().map(|o| (*o).to_owned()));
        DefinitionVm {
            nom: vm.to_owned(),
            paquets: paquets.iter().map(|p| (*p).to_owned()).collect(),
            python_path: Vec::new(),
            modele_rappel: ModeleRappel::Threading,
            composants: Vec::new(),
            commande: Some(commande),
        }
    }

    fn notes(&self, vm: &str) -> Vec<Vec<String>> {
        let texte = fs::read_to_string(self.fichier_notes(vm)).unwrap_or_default();
        texte
            .lines()
            .map(|l| l.split('\t').map(deseschapper).collect())
            .collect()
    }

    /// Les champs (après la clé) de chaque note `cle` de la VM, dans l'ordre.
    fn notes_de(&self, vm: &str, cle: &str) -> Vec<Vec<String>> {
        self.notes(vm)
            .into_iter()
            .filter(|n| n.first().map(String::as_str) == Some(cle))
            .map(|n| n[1..].to_vec())
            .collect()
    }

    fn pids(&self, vm: &str) -> Vec<u32> {
        self.notes_de(vm, "pid")
            .iter()
            .filter_map(|n| n.first().and_then(|p| p.parse().ok()))
            .collect()
    }

    /// Attend au moins `n` notes `cle` (30 s au plus).
    async fn attendre_notes(&self, vm: &str, cle: &str, n: usize) -> Vec<Vec<String>> {
        let debut = Instant::now();
        loop {
            let v = self.notes_de(vm, cle);
            if v.len() >= n {
                return v;
            }
            assert!(
                debut.elapsed() < Duration::from_secs(30),
                "la VM {vm} n'a pas écrit {n} note(s) « {cle} » en 30 s ; notes : {:?}",
                self.notes(vm)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn deseschapper(s: &str) -> String {
    let mut r = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') => r.push('\n'),
                Some('t') => r.push('\t'),
                Some('r') => r.push('\r'),
                Some(a) => r.push(a),
                None => {}
            }
        } else {
            r.push(c);
        }
    }
    r
}

// ================================================================== espion de la transaction

/// Transaction du service vue par le pont : enregistre chaque appel relayé.
#[derive(Default)]
struct Espion {
    appels: Mutex<Vec<String>>,
    ecritures: Mutex<Vec<(String, String)>>,
    templates: Mutex<Vec<ParametresTemplate>>,
    lenteur_lire: Option<Duration>,
    lire_abandonne: Mutex<Option<Instant>>,
}

impl Espion {
    fn noter(&self, appel: String) {
        if let Ok(mut a) = self.appels.lock() {
            a.push(appel);
        }
    }
}

/// Note l'instant où le `lire` lent est abandonné (futur détruit).
struct Garde<'a>(&'a Mutex<Option<Instant>>);

impl Drop for Garde<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.0.lock() {
            *g = Some(Instant::now());
        }
    }
}

impl AccesTransactionService for Espion {
    fn lire<'a>(
        &'a self,
        chemin: &'a str,
    ) -> FuturRappel<'a, Result<Option<String>, ErreurService>> {
        Box::pin(async move {
            self.noter(format!("lire {chemin}"));
            if let Some(d) = self.lenteur_lire {
                let _garde = Garde(&self.lire_abandonne);
                tokio::time::sleep(d).await;
            }
            Ok(Some("v-lu".to_owned()))
        })
    }

    fn ecrire<'a>(
        &'a self,
        chemin: &'a str,
        valeur: &'a str,
    ) -> FuturRappel<'a, Result<(), ErreurService>> {
        Box::pin(async move {
            self.noter(format!("ecrire {chemin}={valeur}"));
            if let Ok(mut e) = self.ecritures.lock() {
                e.push((chemin.to_owned(), valeur.to_owned()));
            }
            Ok(())
        })
    }

    fn creer<'a>(&'a self, chemin: &'a str) -> FuturRappel<'a, Result<(), ErreurService>> {
        Box::pin(async move {
            self.noter(format!("creer {chemin}"));
            Ok(())
        })
    }

    fn supprimer<'a>(&'a self, chemin: &'a str) -> FuturRappel<'a, Result<(), ErreurService>> {
        Box::pin(async move {
            self.noter(format!("supprimer {chemin}"));
            Ok(())
        })
    }

    fn existe<'a>(&'a self, chemin: &'a str) -> FuturRappel<'a, Result<bool, ErreurService>> {
        Box::pin(async move {
            self.noter(format!("existe {chemin}"));
            Ok(true)
        })
    }

    fn lister_cles<'a>(
        &'a self,
        chemin: &'a str,
        _depuis: Option<&'a [String]>,
        _taille_lot: u32,
    ) -> FuturRappel<'a, Result<LotCles, ErreurService>> {
        Box::pin(async move {
            self.noter(format!("lister {chemin}"));
            Ok(LotCles {
                cles: vec![vec!["a".to_owned()], vec!["b".to_owned()]],
                reprise: None,
            })
        })
    }

    fn schema<'a>(
        &'a self,
        chemin: &'a str,
    ) -> FuturRappel<'a, Result<DescriptionNoeud, ErreurService>> {
        Box::pin(async move {
            self.noter(format!("schema {chemin}"));
            Ok(DescriptionNoeud {
                nom: "liste".to_owned(),
                espace_de_noms: "urn:exemple".to_owned(),
                genre: GenreNoeud::Liste,
                type_yang: None,
                cles: vec!["nom".to_owned()],
                enfants: vec!["nom".to_owned(), "valeur".to_owned()],
                presence: false,
                config: true,
            })
        })
    }

    fn appliquer_template<'a>(
        &'a self,
        parametres: &'a ParametresTemplate,
    ) -> FuturRappel<'a, Result<(), ErreurService>> {
        Box::pin(async move {
            self.noter(format!("template {}", parametres.nom));
            if let Ok(mut t) = self.templates.lock() {
                t.push(parametres.clone());
            }
            Ok(())
        })
    }

    fn valider<'a>(&'a self) -> FuturRappel<'a, Result<Vec<String>, ErreurService>> {
        Box::pin(async move {
            self.noter("valider".to_owned());
            Ok(Vec::new())
        })
    }
}

// ================================================================== outils

const LIMITE: Duration = Duration::from_secs(30);

fn contexte(point: &str, chemin: &str, props: Proprietes, acces: Arc<Espion>) -> ContexteRappel {
    ContexteRappel {
        point: point.to_owned(),
        chemin_service: chemin.to_owned(),
        proprietes: props,
        acces,
        traceparent: None,
        delai: None,
    }
}

async fn demarrer(config: ConfigPont) -> PontPython {
    match tokio::time::timeout(LIMITE, PontPython::demarrer(config)).await {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => panic!("demarrer a échoué : {e:?}"),
        Err(_) => panic!("demarrer bloqué plus de 30 s"),
    }
}

async fn lancer(pont: &PontPython, definition: DefinitionVm) -> IdVm {
    let nom = definition.nom.clone();
    match tokio::time::timeout(LIMITE, pont.lancer_vm(definition)).await {
        Ok(Ok(id)) => id,
        Ok(Err(e)) => panic!("lancer_vm({nom}) a échoué : {e:?}"),
        Err(_) => panic!("lancer_vm({nom}) bloqué plus de 30 s"),
    }
}

async fn creer(
    pont: &PontPython,
    ctx: ContexteRappel,
) -> Result<ResultatRappel, ErreurRappelExterne> {
    let rappel = pont.rappel_pour(&ctx.point);
    match tokio::time::timeout(LIMITE, rappel.creer(ctx)).await {
        Ok(r) => r,
        Err(_) => panic!("create bloqué plus de 30 s"),
    }
}

fn etat_de(pont: &PontPython, vm: &str) -> Option<EtatVm> {
    pont.etat_vms().into_iter().find(|e| e.id.nom() == vm)
}

/// Attend que la VM ait le statut voulu (au plus `limite`).
async fn attendre_statut(
    pont: &PontPython,
    vm: &str,
    statut: StatutVm,
    limite: Duration,
) -> EtatVm {
    let debut = Instant::now();
    loop {
        if let Some(e) = etat_de(pont, vm)
            && e.statut == statut
        {
            return e;
        }
        assert!(
            debut.elapsed() < limite,
            "la VM {vm} n'est pas {statut:?} après {limite:?} : {:?}",
            etat_de(pont, vm)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn attendre_prete(pont: &PontPython, vm: &str) -> EtatVm {
    attendre_statut(pont, vm, StatutVm::Prete, Duration::from_secs(20)).await
}

/// Vrai tant que le processus existe et n'est pas un zombie.
fn vivant(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => match s.rfind(')') {
            Some(i) => !matches!(
                s[i + 1..].trim_start().chars().next(),
                Some('Z' | 'X') | None
            ),
            None => false,
        },
        Err(_) => false,
    }
}

async fn attendre_morts(pids: &[u32], limite: Duration) {
    let debut = Instant::now();
    while pids.iter().any(|p| vivant(*p)) {
        assert!(
            debut.elapsed() < limite,
            "processus encore vivants après {limite:?} : {:?}",
            pids.iter().filter(|p| vivant(**p)).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ================================================================== outils des pannes

/// Croissance maximale admise de la mémoire du serveur pendant une panne : 256 Mio.
const BUDGET_MEMOIRE_KIO: u64 = 256 * 1024;

/// Mémoire résidente du processus des tests (le serveur), en Kio.
fn rss_kio() -> u64 {
    fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            l.strip_prefix("VmRSS:")
                .and_then(|r| r.trim().trim_end_matches("kB").trim().parse().ok())
        })
        .unwrap_or_else(|| panic!("VmRSS illisible dans /proc/self/status"))
}

fn memoire_bornee(avant: u64) {
    let apres = rss_kio();
    assert!(
        apres.saturating_sub(avant) < BUDGET_MEMOIRE_KIO,
        "mémoire du serveur hors budget : {avant} Kio -> {apres} Kio"
    );
}

/// Lance la VM témoin (saine) et attend qu'elle soit prête.
async fn lancer_temoin(banc: &Banc, pont: &PontPython, vm: &str) {
    lancer(pont, banc.definition(vm, &[])).await;
    attendre_prete(pont, vm).await;
}

/// Le serveur répond toujours : un `create` sur la VM témoin réussit.
async fn serveur_repond(pont: &PontPython, temoin: &str) {
    let r = creer(
        pont,
        contexte(
            &format!("pt-{temoin}"),
            "/temoin{1}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    match r {
        Ok(r) => assert!(r.proprietes.contains(&("vm".to_owned(), temoin.to_owned()))),
        Err(e) => panic!("le serveur ne répond plus (VM témoin {temoin}) : {e:?}"),
    }
}

fn est_vm_morte(r: &Result<ResultatRappel, ErreurRappelExterne>, vm: &str) -> bool {
    matches!(r, Err(ErreurRappelExterne::VmMorte { vm: v }) if v == vm)
}

/// Attend un lancement de plus que `n` puis le statut `Prete`.
async fn attendre_relance(banc: &Banc, pont: &PontPython, vm: &str, n: usize) -> EtatVm {
    banc.attendre_notes(vm, "pid", n + 1).await;
    attendre_prete(pont, vm).await
}

fn derniere_erreur(pont: &PontPython, vm: &str) -> ErreurVm {
    etat_de(pont, vm)
        .and_then(|e| e.derniere_erreur)
        .unwrap_or_else(|| panic!("dernière erreur attendue pour {vm}"))
}

fn sans_controle(s: &str, garder_saut: bool) -> bool {
    s.chars().all(|c| {
        (garder_saut && (c == '\n' || c == '\t'))
            || !(c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'))
    })
}

// ================================================================== tests

// exigence: BRIEF-PROD-1, NSO-PYAPI-VM-06
#[tokio::test(flavor = "multi_thread")]
async fn panne_exception_python_dans_create() {
    let banc = Banc::nouveau("exc");
    let pont = demarrer(banc.config()).await;
    lancer_temoin(&banc, &pont, "exc-temoin").await;
    lancer(&pont, banc.definition("exc", &[])).await;
    attendre_prete(&pont, "exc").await;
    let avant = rss_kio();
    let r = creer(
        &pont,
        contexte(
            "pt-exc",
            "/m-exception/1",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    match r {
        Err(ErreurRappelExterne::Exception {
            classe,
            message,
            trace,
        }) => {
            assert!(classe.starts_with("ValueError"), "classe : {classe:?}");
            assert!(classe.len() <= 256 && sans_controle(&classe, false));
            assert!(message.contains("valeur refusee"), "message : {message:?}");
            assert!(message.len() <= 1024, "message borné à 1 024 octets");
            assert!(
                sans_controle(&message, false),
                "message assaini : {message:?}"
            );
            assert!(message.ends_with('\u{2026}'), "troncature marquée");
            assert!(
                trace.starts_with("Traceback") && trace.contains('\n'),
                "trace : {trace:?}"
            );
            assert!(trace.len() <= 8192, "trace bornée à 8 192 octets");
            assert!(sans_controle(&trace, true), "trace assainie");
        }
        autre => panic!("ExceptionPython attendue : {autre:?}"),
    }
    let r = creer(
        &pont,
        contexte("pt-exc", "/ok{2}", Vec::new(), Arc::new(Espion::default())),
    )
    .await;
    assert!(r.is_ok(), "la VM sert la demande suivante : {r:?}");
    assert_eq!(
        banc.pids("exc").len(),
        1,
        "VM toujours vivante, jamais relancée"
    );
    assert!(vivant(banc.pids("exc")[0]));
    serveur_repond(&pont, "exc-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: BRIEF-PROD-1, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn panne_sortie_brutale_exit_3() {
    let banc = Banc::nouveau("exit");
    let pont = demarrer(banc.config()).await;
    lancer_temoin(&banc, &pont, "exit-temoin").await;
    lancer(&pont, banc.definition("sortie", &[])).await;
    attendre_prete(&pont, "sortie").await;
    let avant = rss_kio();
    let premier = banc.pids("sortie")[0];
    let r = creer(
        &pont,
        contexte(
            "pt-sortie",
            "/m-exit3/1",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(est_vm_morte(&r, "sortie"), "VmMorte attendue : {r:?}");
    let erreur = derniere_erreur(&pont, "sortie");
    assert!(erreur.classe.contains("VmMorte"), "{erreur:?}");
    assert!(
        erreur.message.contains("code 3"),
        "code de sortie 3 : {erreur:?}"
    );
    let etat = attendre_relance(&banc, &pont, "sortie", 1).await;
    assert!(etat.relances >= 1);
    assert!(!vivant(premier));
    let r = creer(
        &pont,
        contexte(
            "pt-sortie",
            "/ok{2}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "VM relancée et servie : {r:?}");
    assert!(pont.compteurs().relances >= 1);
    serveur_repond(&pont, "exit-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn panne_signal_kill_et_abort() {
    let banc = Banc::nouveau("signal");
    let pont = demarrer(banc.config()).await;
    lancer_temoin(&banc, &pont, "signal-temoin").await;
    lancer(&pont, banc.definition("signaux", &[])).await;
    attendre_prete(&pont, "signaux").await;
    let avant = rss_kio();
    for (n, (mode, signal)) in [("kill", "signal 9"), ("abort", "signal 6")]
        .iter()
        .enumerate()
    {
        let r = creer(
            &pont,
            contexte(
                "pt-signaux",
                &format!("/m-{mode}/{n}"),
                Vec::new(),
                Arc::new(Espion::default()),
            ),
        )
        .await;
        assert!(
            est_vm_morte(&r, "signaux"),
            "{mode} : VmMorte attendue : {r:?}"
        );
        let erreur = derniere_erreur(&pont, "signaux");
        assert!(erreur.classe.contains("VmMorte"), "{erreur:?}");
        assert!(
            erreur.message.contains(signal),
            "{mode} : {signal} : {erreur:?}"
        );
        attendre_relance(&banc, &pont, "signaux", n + 1).await;
    }
    let r = creer(
        &pont,
        contexte(
            "pt-signaux",
            "/ok{3}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    serveur_repond(&pont, "signal-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: NSO-PYAPI-DELAI-02, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn panne_boucle_sans_fin_delai_de_requete() {
    let banc = Banc::nouveau("boucle");
    let mut config = banc.config();
    config.delai_requete = Duration::from_secs(10);
    let pont = demarrer(config).await;
    lancer_temoin(&banc, &pont, "boucle-temoin").await;
    lancer(&pont, banc.definition("boucle", &[])).await;
    attendre_prete(&pont, "boucle").await;
    let avant = rss_kio();
    let premier = banc.pids("boucle")[0];
    let rappel = pont.rappel_pour("pt-boucle");
    let mut autres = Vec::new();
    for i in 0..2 {
        let rappel = rappel.clone();
        let ctx = contexte(
            "pt-boucle",
            &format!("/m-lent/{i}"),
            Vec::new(),
            Arc::new(Espion::default()),
        );
        autres.push(tokio::spawn(async move { rappel.creer(ctx).await }));
    }
    banc.attendre_notes("boucle", "create", 2).await;
    let mut ctx = contexte(
        "pt-boucle",
        "/m-boucle/9",
        Vec::new(),
        Arc::new(Espion::default()),
    );
    ctx.delai = Some(Duration::from_secs(1));
    let debut = Instant::now();
    let r = creer(&pont, ctx).await;
    let duree = debut.elapsed();
    match r {
        Err(ErreurRappelExterne::DelaiDepasse { delai_ms }) => {
            assert_eq!(delai_ms, 1000, "le plus court des deux délais l'emporte")
        }
        autre => panic!("DelaiDepasse attendu : {autre:?}"),
    }
    assert!(
        duree >= Duration::from_millis(900) && duree < Duration::from_secs(5),
        "délai de requête appliqué : {duree:?}"
    );
    for (i, t) in autres.into_iter().enumerate() {
        let r = match tokio::time::timeout(Duration::from_secs(8), t).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => panic!("tâche {i} : {e}"),
            Err(_) => panic!("demande en attente {i} bloquée"),
        };
        assert!(
            est_vm_morte(&r, "boucle"),
            "les autres demandes reçoivent VmMorte : {r:?}"
        );
    }
    assert!(debut.elapsed() < Duration::from_secs(9), "aucun blocage");
    attendre_morts(&[premier], Duration::from_secs(5)).await;
    attendre_relance(&banc, &pont, "boucle", 1).await;
    let r = creer(
        &pont,
        contexte(
            "pt-boucle",
            "/ok{3}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    let c = pont.compteurs();
    assert!(c.delais_depasses >= 1 && c.relances >= 1, "{c:?}");
    serveur_repond(&pont, "boucle-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: NSO-PYAPI-DELAI-01
#[tokio::test(flavor = "multi_thread")]
async fn panne_vm_ne_dit_jamais_bonjour() {
    let banc = Banc::nouveau("muet");
    let mut config = banc.config();
    config.delai_connexion = Duration::from_secs(1);
    config.echecs_avant_en_echec = 1;
    let pont = demarrer(config).await;
    lancer_temoin(&banc, &pont, "muet-temoin").await;
    let avant = rss_kio();
    let debut = Instant::now();
    let r = tokio::time::timeout(
        LIMITE,
        pont.lancer_vm(banc.definition("muet", &["demarrage=muet"])),
    )
    .await
    .unwrap_or_else(|_| panic!("lancer_vm bloqué"));
    let duree = debut.elapsed();
    match r {
        Err(ErreurCompat::VmDemarrage { vm, .. }) => assert_eq!(vm, "muet"),
        autre => panic!("VmDemarrage attendu : {autre:?}"),
    }
    assert!(
        duree >= Duration::from_millis(900) && duree < Duration::from_secs(8),
        "délai de connexion appliqué : {duree:?}"
    );
    let pids = banc.pids("muet");
    assert_eq!(pids.len(), 1);
    attendre_morts(&pids, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(banc.pids("muet").len(), 1, "aucune relance après EnEchec");
    serveur_repond(&pont, "muet-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: BRIEF-PERF-8, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn panne_memoire_sans_fin_limite_de_la_vm() {
    let banc = Banc::nouveau("memoire");

    // En dessous du minimum (512 Mio) : refus net, aucune VM lancée.
    let mut trop_petit = banc.config();
    trop_petit.memoire_max_mio = Some(256);
    if let Ok(pont) = PontPython::demarrer(trop_petit).await {
        let r = pont.lancer_vm(banc.definition("mem-petit", &[])).await;
        assert!(
            matches!(r, Err(ErreurCompat::VmDemarrage { .. })),
            "256 Mio refusés : {r:?}"
        );
        assert!(banc.pids("mem-petit").is_empty());
        pont.arreter().await;
    }

    let mut config = banc.config();
    config.memoire_max_mio = Some(512);
    let pont = demarrer(config).await;
    lancer_temoin(&banc, &pont, "mem-temoin").await;
    lancer(&pont, banc.definition("memoire", &[])).await;
    attendre_prete(&pont, "memoire").await;
    let avant = rss_kio();
    let r = creer(
        &pont,
        contexte(
            "pt-memoire",
            "/m-memoire/1",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    match &r {
        Err(ErreurRappelExterne::Exception { classe, .. }) => assert_eq!(classe, "MemoryError"),
        Err(ErreurRappelExterne::VmMorte { vm }) => assert_eq!(vm, "memoire"),
        autre => panic!("MemoryError ou VmMorte attendu : {autre:?}"),
    }
    assert!(
        banc.notes_de("memoire", "memoire_sans_limite").is_empty(),
        "la VM a pu dépasser sa limite de 512 Mio"
    );
    for n in banc.notes_de("memoire", "memoire_erreur") {
        let mio: u64 = n[0].parse().unwrap_or(u64::MAX);
        assert!(mio <= 512, "allocation arrêtée sous la limite : {mio} Mio");
    }
    serveur_repond(&pont, "mem-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: BRIEF-TEST-7, BRIEF-PROD-1
#[tokio::test(flavor = "multi_thread")]
async fn panne_message_mal_forme_ou_reponse_inconnue() {
    let banc = Banc::nouveau("malforme");
    let mut config = banc.config();
    config.taille_max_message = 1 << 20;
    let pont = demarrer(config).await;
    lancer_temoin(&banc, &pont, "mal-temoin").await;
    lancer(
        &pont,
        banc.definition(
            "malforme",
            &[
                "create@0=id_inconnu",
                "create@1=double",
                "create@2=octets",
                "create@3=enorme",
            ],
        ),
    )
    .await;
    attendre_prete(&pont, "malforme").await;
    let avant = rss_kio();
    let cas = [
        "réponse à une demande inconnue",
        "réponse en double",
        "octets mal formés",
        "message énorme",
    ];
    for (n, quoi) in cas.iter().enumerate() {
        let r = creer(
            &pont,
            contexte(
                "pt-malforme",
                &format!("/cas{{{n}}}"),
                Vec::new(),
                Arc::new(Espion::default()),
            ),
        )
        .await;
        if n != 1 {
            assert!(
                matches!(
                    r,
                    Err(ErreurRappelExterne::Protocole { .. } | ErreurRappelExterne::VmMorte { .. })
                ),
                "{quoi} : ProtocolePont attendu : {r:?}"
            );
        }
        let ancien = banc.pids("malforme")[n];
        banc.attendre_notes("malforme", "pid", n + 2).await;
        attendre_morts(&[ancien], Duration::from_secs(5)).await;
        if n <= 1 {
            let erreur = derniere_erreur(&pont, "malforme");
            assert!(erreur.classe.contains("Protocole"), "{quoi} : {erreur:?}");
        }
        attendre_prete(&pont, "malforme").await;
    }
    let r = creer(
        &pont,
        contexte(
            "pt-malforme",
            "/cas{4}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "VM relancée et saine : {r:?}");
    assert!(pont.compteurs().relances >= 4);
    serveur_repond(&pont, "mal-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: NSO-PYAPI-LOG-05, BRIEF-PERF-8
#[tokio::test(flavor = "multi_thread")]
async fn panne_sortie_standard_inondee() {
    let banc = Banc::nouveau("inonde");
    let mut config = banc.config();
    config.taille_max_ligne_journal = 256;
    config.debit_journal_max = 50;
    let pont = demarrer(config).await;
    lancer_temoin(&banc, &pont, "inonde-temoin").await;
    let avant = rss_kio();
    let debut = Instant::now();
    lancer(&pont, banc.definition("inonde", &["sortie=inonder"])).await;
    attendre_prete(&pont, "inonde").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let r = creer(
        &pont,
        contexte(
            "pt-inonde",
            "/i{1}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "la VM inondée répond toujours : {r:?}");
    serveur_repond(&pont, "inonde-temoin").await;
    banc.attendre_notes("inonde", "inondation_finie", 1).await;
    let secondes = debut.elapsed().as_secs() + 2;
    let j = journal();
    let lignes: Vec<&str> = j.lines().filter(|l| l.contains("vm:inonde:")).collect();
    assert!(
        (lignes.len() as u64) <= 50 * secondes * 2,
        "débit du journal borné : {} lignes en {secondes} s",
        lignes.len()
    );
    let longue = lignes
        .iter()
        .find(|l| l.contains("LONGUE-AVANT-"))
        .unwrap_or_else(|| panic!("ligne longue absente du journal"));
    assert!(
        longue.contains('\u{2026}'),
        "ligne tronquée et marquée : {longue}"
    );
    assert!(!j.contains(&"z".repeat(257)), "ligne bornée à 256 octets");
    assert!(!j.contains(&"G".repeat(257)), "ligne géante bornée");
    assert_eq!(
        banc.pids("inonde").len(),
        1,
        "ni la VM ni le serveur ne se bloquent"
    );
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: BRIEF-TEST-6, NSO-PYAPI-VM-08
#[tokio::test(flavor = "multi_thread")]
async fn panne_plantage_en_boucle_au_demarrage() {
    let banc = Banc::nouveau("crash");
    let mut config = banc.config();
    config.attente_relance_initiale = Duration::from_millis(300);
    config.attente_relance_max = Duration::from_secs(2);
    config.echecs_avant_en_echec = 5;
    let pont = demarrer(config).await;
    lancer_temoin(&banc, &pont, "crash-temoin").await;
    let avant = rss_kio();
    let r = tokio::time::timeout(
        LIMITE,
        pont.lancer_vm(banc.definition("crash", &["demarrage=crash"])),
    )
    .await
    .unwrap_or_else(|_| panic!("lancer_vm bloqué"));
    assert!(matches!(r, Err(ErreurCompat::VmDemarrage { .. })), "{r:?}");
    let etat = attendre_statut(&pont, "crash", StatutVm::EnEchec, Duration::from_secs(25)).await;
    assert!(etat.derniere_erreur.is_some());
    let n = banc.pids("crash").len();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let instants: Vec<f64> = banc
        .notes_de("crash", "pid")
        .iter()
        .filter_map(|p| p.get(2).and_then(|t| t.parse().ok()))
        .collect();
    assert_eq!(instants.len(), n, "aucune relance après EnEchec");
    assert!(
        (5..=6).contains(&n),
        "5 échecs avant EnEchec : {n} lancements"
    );
    let total = instants[n - 1] - instants[0];
    assert!(
        total >= 3.5,
        "relances avec attente croissante (300, 600, 1 200, 2 000 ms) : {total:.2} s"
    );
    let en_5_s = instants.iter().filter(|t| **t - instants[0] <= 5.0).count();
    assert!(
        en_5_s <= 6,
        "aucune boucle folle : {en_5_s} lancements en 5 s"
    );
    assert_eq!(
        etat_de(&pont, "crash").map(|e| e.statut),
        Some(StatutVm::EnEchec)
    );
    serveur_repond(&pont, "crash-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: BRIEF-TEST-6, NSO-PYAPI-DELAI-04
#[tokio::test(flavor = "multi_thread")]
async fn panne_arret_du_pont_sans_vm_orpheline() {
    let banc = Banc::nouveau("abandon");
    let pont = demarrer(banc.config()).await;
    lancer(&pont, banc.definition("abandon-a", &[])).await;
    lancer(&pont, banc.definition("abandon-b", &[])).await;
    attendre_prete(&pont, "abandon-a").await;
    attendre_prete(&pont, "abandon-b").await;
    let avant = rss_kio();
    let mut taches = Vec::new();
    for vm in ["abandon-a", "abandon-b"] {
        for i in 0..2 {
            let rappel = pont.rappel_pour(&format!("pt-{vm}"));
            let ctx = contexte(
                &format!("pt-{vm}"),
                &format!("/m-lent/{i}"),
                Vec::new(),
                Arc::new(Espion::default()),
            );
            taches.push(tokio::spawn(async move { rappel.creer(ctx).await }));
        }
    }
    banc.attendre_notes("abandon-a", "create", 2).await;
    banc.attendre_notes("abandon-b", "create", 2).await;
    let pids: Vec<u32> = ["abandon-a", "abandon-b"]
        .iter()
        .flat_map(|vm| banc.pids(vm))
        .collect();
    let debut = Instant::now();
    drop(pont);
    for (i, t) in taches.into_iter().enumerate() {
        let r = match tokio::time::timeout(Duration::from_secs(10), t).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => panic!("tâche {i} : {e}"),
            Err(_) => panic!("demande {i} pendante après l'abandon du pont"),
        };
        assert!(r.is_err(), "demande {i} close en erreur : {r:?}");
    }
    assert!(debut.elapsed() < Duration::from_secs(10));
    attendre_morts(&pids, Duration::from_secs(5)).await;
    memoire_bornee(avant);
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn panne_processus_enfants_arretes_avec_la_vm() {
    let banc = Banc::nouveau("enfants");
    let pont = demarrer(banc.config()).await;
    lancer_temoin(&banc, &pont, "enfants-temoin").await;
    let id = lancer(&pont, banc.definition("parent", &["enfants=2"])).await;
    attendre_prete(&pont, "parent").await;
    let avant = rss_kio();
    let enfants: Vec<u32> = banc
        .notes_de("parent", "enfant")
        .iter()
        .filter_map(|n| n[0].parse().ok())
        .collect();
    assert_eq!(enfants.len(), 2);
    assert!(enfants.iter().all(|p| vivant(*p)));
    let r = creer(
        &pont,
        contexte(
            "pt-parent",
            "/m-exit3/1",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(est_vm_morte(&r, "parent"), "{r:?}");
    attendre_morts(&enfants, Duration::from_secs(5)).await;

    attendre_relance(&banc, &pont, "parent", 1).await;
    let seconds: Vec<u32> = banc
        .notes_de("parent", "enfant")
        .iter()
        .skip(2)
        .filter_map(|n| n[0].parse().ok())
        .collect();
    assert_eq!(seconds.len(), 2);
    tokio::time::timeout(LIMITE, pont.arreter_vm(&id))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    let mut tous = seconds.clone();
    tous.extend(banc.pids("parent"));
    attendre_morts(&tous, Duration::from_secs(5)).await;
    serveur_repond(&pont, "enfants-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: BRIEF-TEST-6, NSO-PYAPI-VM-06
#[tokio::test(flavor = "multi_thread")]
async fn panne_coupure_du_flux_rappels_en_plein_create() {
    let banc = Banc::nouveau("coupure");
    let pont = demarrer(banc.config()).await;
    lancer_temoin(&banc, &pont, "coupure-temoin").await;
    lancer(&pont, banc.definition("coupure", &[])).await;
    attendre_prete(&pont, "coupure").await;
    let avant = rss_kio();
    let premier = banc.pids("coupure")[0];
    let debut = Instant::now();
    let r = creer(
        &pont,
        contexte(
            "pt-coupure",
            "/m-couper/1",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(
        matches!(
            r,
            Err(ErreurRappelExterne::VmMorte { .. } | ErreurRappelExterne::Protocole { .. })
        ),
        "VmMorte ou ProtocolePont : {r:?}"
    );
    assert!(
        debut.elapsed() < Duration::from_secs(8),
        "erreur sans attendre le délai de requête"
    );
    attendre_morts(&[premier], Duration::from_secs(5)).await;
    attendre_relance(&banc, &pont, "coupure", 1).await;
    let r = creer(
        &pont,
        contexte(
            "pt-coupure",
            "/ok{2}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    serveur_repond(&pont, "coupure-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn panne_repertoire_d_etat_non_inscriptible() {
    let banc = Banc::nouveau("lecture");
    let config = banc.config();
    let etat = config.repertoire_etat.clone();
    fs::set_permissions(&etat, fs::Permissions::from_mode(0o500)).unwrap_or_else(|e| panic!("{e}"));
    let nom_etat = etat.display().to_string();
    match PontPython::demarrer(config.clone()).await {
        Err(e) => assert!(
            matches!(
                e,
                ErreurCompat::Io { .. } | ErreurCompat::VmDemarrage { .. }
            ) && format!("{e} {e:?}").contains(&nom_etat),
            "l'erreur nomme le répertoire : {e:?}"
        ),
        Ok(pont) => {
            match pont.lancer_vm(banc.definition("lecture", &[])).await {
                Err(ErreurCompat::VmDemarrage { raison, .. }) => {
                    assert!(raison.contains(&nom_etat), "raison : {raison}")
                }
                autre => panic!("VmDemarrage attendu : {autre:?}"),
            }
            pont.arreter().await;
        }
    }
    assert!(banc.pids("lecture").is_empty(), "aucune VM lancée");
    assert!(!config.repertoire_pont().join("lecture.sock").exists());

    fs::set_permissions(&etat, fs::Permissions::from_mode(0o700)).unwrap_or_else(|e| panic!("{e}"));
    let pont = demarrer(config).await;
    lancer(&pont, banc.definition("lecture", &[])).await;
    attendre_prete(&pont, "lecture").await;
    let r = creer(
        &pont,
        contexte(
            "pt-lecture",
            "/l{1}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "le pont est utilisable après correction : {r:?}");
    pont.arreter().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn panne_python_introuvable() {
    let banc = Banc::nouveau("introuvable");
    let mut config = banc.config();
    config.echecs_avant_en_echec = 3;
    let pont = demarrer(config).await;
    lancer_temoin(&banc, &pont, "intr-temoin").await;
    let avant = rss_kio();
    let mut def = banc.definition("introuvable", &[]);
    if let Some(c) = def.commande.as_mut() {
        c[0] = "/nexiste-pas-nos612/python3-nos-absent".to_owned();
    }
    let r = tokio::time::timeout(LIMITE, pont.lancer_vm(def))
        .await
        .unwrap_or_else(|_| panic!("lancer_vm bloqué"));
    match r {
        Err(ErreurCompat::VmDemarrage { vm, raison }) => {
            assert_eq!(vm, "introuvable");
            assert!(raison.contains("python3-nos-absent"), "raison : {raison}");
        }
        autre => panic!("VmDemarrage attendu : {autre:?}"),
    }
    attendre_statut(
        &pont,
        "introuvable",
        StatutVm::EnEchec,
        Duration::from_secs(20),
    )
    .await;
    serveur_repond(&pont, "intr-temoin").await;
    memoire_bornee(avant);
    pont.arreter().await;
}
