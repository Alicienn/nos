//! Tests verrouillés de WP612T : supervision du processus Python, une panne par test.
//!
//! Contrat : proposition WP601 § 6 (`agentwork/proposals/contrats/WP601-contrat-j6-compat.md`). Pour chaque
//! panne, en plus du résultat propre, le test vérifie que le serveur répond toujours (un `create` sur une VM
//! témoin réussit) et que la mémoire du serveur reste bornée (`VmRSS` de `/proc/self/status` avant et après).
//! Les VM de test sont des scripts Python écrits par les tests (talons `ncs._proto` seulement) ; les signaux
//! sont envoyés par le script lui-même. Le banc (script, capture du journal, espion) est le même que celui de
//! `python_bridge.rs`, recopié ici car chaque fichier de tests est autonome.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nos_compat::errors::CompatError;
use nos_compat::meta_package::CallbackModel;
use nos_compat::python_bridge::{
    ConfigBridge, DefinitionVm, VmError, VmState, IdVm, PythonBridge, VmStatus,
};
use nos_services::errors::ServiceError;
use nos_services::servicepoint::{
    ServiceTransactionAccess, CallbackContext, NodeDescription, ExternalCallbackError, FutureCallback,
    NodeKind, KeyBatch, TemplateParameters, Properties, CallbackResult,
};

// ================================================================== script de la VM de test

/// VM de test : parle au pont par les talons gRPC de `ncs._proto` ; aucun code NSO. Arguments : le fichier
/// de notes, puis des options `clusteré=value` (`clusteré@<n>=value` : seulement pour le n-ième lancement, à partir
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

/// Le Python des tests : programme absolu et dossiers à mettre dans `python_bridge_paths`.
struct EnvPython {
    program: String,
    paths: Vec<PathBuf>,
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
        let output = std::process::Command::new("python3")
            .args(["-c", code])
            .output()
            .unwrap_or_else(|e| {
                panic!("python3 est requis par les tests du pont (environnement de test documenté) : {e}")
            });
        assert!(
            output.status.success(),
            "python3 doit pouvoir importer grpcio et protobuf (action humaine : pip install --user grpcio protobuf) : {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(lines.len() >= 4, "sortie inattendue de python3 : {text}");
        let mut paths = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("python")];
        for l in &lines[1..] {
            let p = PathBuf::from(l);
            if p.is_absolute() && p.is_dir() && !l.contains(':') && !paths.contains(&p) {
                paths.push(p);
            }
        }
        EnvPython {
            program: lines[0].to_owned(),
            paths,
        }
    })
}

// ================================================================== capture du journal du serveur

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

const CAPTURE_MAX: usize = 64 << 20;

impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(buffer);
        let noise = [
            " h2::",
            " hyper",
            " tonic::",
            " tower",
            " mio::",
            " tokio_util",
        ]
        .iter()
        .any(|b| text.contains(b));
        if !noise
            && let Ok(mut v) = self.0.lock()
            && v.len() + buffer.len() <= CAPTURE_MAX
        {
            v.extend_from_slice(buffer);
        }
        Ok(buffer.len())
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
        let subscriber = tracing_subscriber::fmt()
            .with_writer(c.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        c
    })
}

fn log() -> String {
    let bytes = capture().0.lock().map(|t| t.clone()).unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

// ================================================================== dossier temporaire et banc

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Folder {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("nos612-{}-{n}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p)
            .unwrap_or_else(|e| panic!("dossier temporaire {} : {e}", p.display()));
        Folder(p)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.0.join("etat"), fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Bench {
    folder: Folder,
    script: PathBuf,
}

impl Bench {
    fn new(label: &str) -> Bench {
        let _ = env_python();
        let _ = capture();
        let folder = Folder::new(label);
        let script = folder.0.join("vm_test.py");
        fs::write(&script, SCRIPT_VM).unwrap_or_else(|e| panic!("écriture du script : {e}"));
        fs::create_dir_all(folder.0.join("etat"))
            .unwrap_or_else(|e| panic!("dossier d'état : {e}"));
        Bench { folder, script }
    }

    fn root(&self) -> &Path {
        &self.folder.0
    }

    /// Réglages courts pour les tests (jamais les défauts).
    fn config(&self) -> ConfigBridge {
        let py = env_python();
        ConfigBridge {
            state_directory: self.root().join("etat"),
            program_python: py.program.clone(),
            emulated_ncs_version: "6.1.21".to_owned(),
            connection_timeout: Duration::from_secs(10),
            new_session_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(20),
            action_timeout: Duration::from_secs(20),
            stop_timeout: Duration::from_secs(1),
            flow_open_timeout: Duration::from_secs(15),
            period_monitoring_parent: Duration::from_secs(1),
            waiting_relaunch_initial: Duration::from_millis(50),
            waiting_relaunch_max: Duration::from_millis(400),
            failures_before_failed: 5,
            max_memory_mib: None,
            python_bridge_paths: py.paths.clone(),
            max_simultaneous_callbacks: 8,
            max_message_size: 4 << 20,
            max_log_line_size: 1024,
            max_log_throughput: 200,
        }
    }

    fn notes_file(&self, vm: &str) -> PathBuf {
        self.root().join(format!("notes-{vm}.txt"))
    }

    /// Une VM de test : paquet `package-<vm>`, point `point-<vm>` (sauf option `points`).
    fn definition(&self, vm: &str, options: &[&str]) -> DefinitionVm {
        self.definition_packages(vm, &[&format!("paquet-{vm}")], options)
    }

    fn definition_packages(&self, vm: &str, packages: &[&str], options: &[&str]) -> DefinitionVm {
        let py = env_python();
        let mut command = vec![
            py.program.clone(),
            "-B".to_owned(),
            self.script.display().to_string(),
            self.notes_file(vm).display().to_string(),
            format!("paquets={}", packages.join(",")),
        ];
        command.extend(options.iter().map(|o| (*o).to_owned()));
        DefinitionVm {
            name: vm.to_owned(),
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
            python_path: Vec::new(),
            callback_model: CallbackModel::Threading,
            components: Vec::new(),
            command: Some(command),
        }
    }

    fn notes(&self, vm: &str) -> Vec<Vec<String>> {
        let text = fs::read_to_string(self.notes_file(vm)).unwrap_or_default();
        text
            .lines()
            .map(|l| l.split('\t').map(unescape).collect())
            .collect()
    }

    /// Les champs (après la clé) de chaque note `key` de la VM, dans l'ordre.
    fn notes_of(&self, vm: &str, key: &str) -> Vec<Vec<String>> {
        self.notes(vm)
            .into_iter()
            .filter(|n| n.first().map(String::as_str) == Some(key))
            .map(|n| n[1..].to_vec())
            .collect()
    }

    fn pids(&self, vm: &str) -> Vec<u32> {
        self.notes_of(vm, "pid")
            .iter()
            .filter_map(|n| n.first().and_then(|p| p.parse().ok()))
            .collect()
    }

    /// Attend au moins `n` notes `key` (30 s au plus).
    async fn wait_notes(&self, vm: &str, key: &str, n: usize) -> Vec<Vec<String>> {
        let start = Instant::now();
        loop {
            let v = self.notes_of(vm, key);
            if v.len() >= n {
                return v;
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "la VM {vm} n'a pas écrit {n} note(s) « {key} » en 30 s ; notes : {:?}",
                self.notes(vm)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn unescape(s: &str) -> String {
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
struct Spy {
    calls: Mutex<Vec<String>>,
    writes: Mutex<Vec<(String, String)>>,
    templates: Mutex<Vec<TemplateParameters>>,
    slowness_read: Option<Duration>,
    read_abandoned: Mutex<Option<Instant>>,
}

impl Spy {
    fn note(&self, call: String) {
        if let Ok(mut a) = self.calls.lock() {
            a.push(call);
        }
    }
}

/// Note l'instant où le `read` lent est abandonné (futur détruit).
struct Guard<'a>(&'a Mutex<Option<Instant>>);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.0.lock() {
            *g = Some(Instant::now());
        }
    }
}

impl ServiceTransactionAccess for Spy {
    fn read<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<Option<String>, ServiceError>> {
        Box::pin(async move {
            self.note(format!("lire {path}"));
            if let Some(d) = self.slowness_read {
                let _guard = Guard(&self.read_abandoned);
                tokio::time::sleep(d).await;
            }
            Ok(Some("v-lu".to_owned()))
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a str,
        value: &'a str,
    ) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            self.note(format!("ecrire {path}={value}"));
            if let Ok(mut e) = self.writes.lock() {
                e.push((path.to_owned(), value.to_owned()));
            }
            Ok(())
        })
    }

    fn create<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            self.note(format!("creer {path}"));
            Ok(())
        })
    }

    fn delete<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            self.note(format!("delete {path}"));
            Ok(())
        })
    }

    fn exists<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<bool, ServiceError>> {
        Box::pin(async move {
            self.note(format!("existe {path}"));
            Ok(true)
        })
    }

    fn list_keys<'a>(
        &'a self,
        path: &'a str,
        _since: Option<&'a [String]>,
        _batch_size: u32,
    ) -> FutureCallback<'a, Result<KeyBatch, ServiceError>> {
        Box::pin(async move {
            self.note(format!("lister {path}"));
            Ok(KeyBatch {
                keys: vec![vec!["a".to_owned()], vec!["b".to_owned()]],
                resumption: None,
            })
        })
    }

    fn schema<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<NodeDescription, ServiceError>> {
        Box::pin(async move {
            self.note(format!("schema {path}"));
            Ok(NodeDescription {
                name: "liste".to_owned(),
                namespace: "urn:exemple".to_owned(),
                kind: NodeKind::List,
                type_yang: None,
                keys: vec!["nom".to_owned()],
                children: vec!["nom".to_owned(), "valeur".to_owned()],
                presence: false,
                config: true,
            })
        })
    }

    fn apply_template<'a>(
        &'a self,
        parameters: &'a TemplateParameters,
    ) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            self.note(format!("template {}", parameters.name));
            if let Ok(mut t) = self.templates.lock() {
                t.push(parameters.clone());
            }
            Ok(())
        })
    }

    fn validate<'a>(&'a self) -> FutureCallback<'a, Result<Vec<String>, ServiceError>> {
        Box::pin(async move {
            self.note("valider".to_owned());
            Ok(Vec::new())
        })
    }
}

// ================================================================== outils

const LIMIT: Duration = Duration::from_secs(30);

fn context(point: &str, path: &str, props: Properties, access: Arc<Spy>) -> CallbackContext {
    CallbackContext {
        point: point.to_owned(),
        service_path: path.to_owned(),
        properties: props,
        access,
        traceparent: None,
        timeout: None,
    }
}

async fn start(config: ConfigBridge) -> PythonBridge {
    match tokio::time::timeout(LIMIT, PythonBridge::start(config)).await {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => panic!("start a échoué : {e:?}"),
        Err(_) => panic!("start bloqué plus de 30 s"),
    }
}

async fn launch(bridge: &PythonBridge, definition: DefinitionVm) -> IdVm {
    let name = definition.name.clone();
    match tokio::time::timeout(LIMIT, bridge.launch_vm(definition)).await {
        Ok(Ok(id)) => id,
        Ok(Err(e)) => panic!("launch_vm({name}) a échoué : {e:?}"),
        Err(_) => panic!("launch_vm({name}) bloqué plus de 30 s"),
    }
}

async fn create(
    bridge: &PythonBridge,
    ctx: CallbackContext,
) -> Result<CallbackResult, ExternalCallbackError> {
    let callback = bridge.callback_for(&ctx.point);
    match tokio::time::timeout(LIMIT, callback.create(ctx)).await {
        Ok(r) => r,
        Err(_) => panic!("create bloqué plus de 30 s"),
    }
}

fn state_of(bridge: &PythonBridge, vm: &str) -> Option<VmState> {
    bridge.vms_state().into_iter().find(|e| e.id.name() == vm)
}

/// Attend que la VM ait le statut voulu (au plus `limit`).
async fn wait_status(
    bridge: &PythonBridge,
    vm: &str,
    status: VmStatus,
    limit: Duration,
) -> VmState {
    let start = Instant::now();
    loop {
        if let Some(e) = state_of(bridge, vm)
            && e.status == status
        {
            return e;
        }
        assert!(
            start.elapsed() < limit,
            "la VM {vm} n'est pas {status:?} après {limit:?} : {:?}",
            state_of(bridge, vm)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_ready(bridge: &PythonBridge, vm: &str) -> VmState {
    wait_status(bridge, vm, VmStatus::Ready, Duration::from_secs(20)).await
}

/// Vrai tant que le processus existe et n'est pas un zombie.
fn alive(pid: u32) -> bool {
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

async fn wait_dead(pids: &[u32], limit: Duration) {
    let start = Instant::now();
    while pids.iter().any(|p| alive(*p)) {
        assert!(
            start.elapsed() < limit,
            "processus encore vivants après {limit:?} : {:?}",
            pids.iter().filter(|p| alive(**p)).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// ================================================================== outils des pannes

/// Croissance maximale admise de la mémoire du serveur pendant une panne : 256 Mio.
const MEMORY_BUDGET_KIO: u64 = 256 * 1024;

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

fn memory_bounded(prior: u64) {
    let after = rss_kio();
    assert!(
        after.saturating_sub(prior) < MEMORY_BUDGET_KIO,
        "mémoire du serveur hors budget : {prior} Kio -> {after} Kio"
    );
}

/// Lance la VM témoin (saine) et attend qu'elle soit prête.
async fn launch_probe(bench: &Bench, bridge: &PythonBridge, vm: &str) {
    launch(bridge, bench.definition(vm, &[])).await;
    wait_ready(bridge, vm).await;
}

/// Le serveur répond toujours : un `create` sur la VM témoin réussit.
async fn server_responds(bridge: &PythonBridge, probe: &str) {
    let r = create(
        bridge,
        context(
            &format!("pt-{probe}"),
            "/temoin{1}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    match r {
        Ok(r) => assert!(r.properties.contains(&("vm".to_owned(), probe.to_owned()))),
        Err(e) => panic!("le serveur ne répond plus (VM témoin {probe}) : {e:?}"),
    }
}

fn is_dead_vm(r: &Result<CallbackResult, ExternalCallbackError>, vm: &str) -> bool {
    matches!(r, Err(ExternalCallbackError::VmDead { vm: v }) if v == vm)
}

/// Attend un lancement de plus que `n` puis le statut `Ready`.
async fn wait_relaunch(bench: &Bench, bridge: &PythonBridge, vm: &str, n: usize) -> VmState {
    bench.wait_notes(vm, "pid", n + 1).await;
    wait_ready(bridge, vm).await
}

fn last_error(bridge: &PythonBridge, vm: &str) -> VmError {
    state_of(bridge, vm)
        .and_then(|e| e.last_error)
        .unwrap_or_else(|| panic!("dernière erreur attendue pour {vm}"))
}

fn without_control(s: &str, keep_hop: bool) -> bool {
    s.chars().all(|c| {
        (keep_hop && (c == '\n' || c == '\t'))
            || !(c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'))
    })
}

// ================================================================== tests

// exigence: BRIEF-PROD-1, NSO-PYAPI-VM-06
#[tokio::test(flavor = "multi_thread")]
async fn failure_python_exception_in_create() {
    let bench = Bench::new("exc");
    let bridge = start(bench.config()).await;
    launch_probe(&bench, &bridge, "exc-temoin").await;
    launch(&bridge, bench.definition("exc", &[])).await;
    wait_ready(&bridge, "exc").await;
    let prior = rss_kio();
    let r = create(
        &bridge,
        context(
            "pt-exc",
            "/m-exception/1",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    match r {
        Err(ExternalCallbackError::Exception {
            class_name,
            message,
            trace,
        }) => {
            assert!(class_name.starts_with("ValueError"), "classe : {class_name:?}");
            assert!(class_name.len() <= 256 && without_control(&class_name, false));
            assert!(message.contains("valeur refusee"), "message : {message:?}");
            assert!(message.len() <= 1024, "message borné à 1 024 octets");
            assert!(
                without_control(&message, false),
                "message assaini : {message:?}"
            );
            assert!(message.ends_with('\u{2026}'), "troncature marquée");
            assert!(
                trace.starts_with("Traceback") && trace.contains('\n'),
                "trace : {trace:?}"
            );
            assert!(trace.len() <= 8192, "trace bornée à 8 192 octets");
            assert!(without_control(&trace, true), "trace assainie");
        }
        other => panic!("ExceptionPython attendue : {other:?}"),
    }
    let r = create(
        &bridge,
        context("pt-exc", "/ok{2}", Vec::new(), Arc::new(Spy::default())),
    )
    .await;
    assert!(r.is_ok(), "la VM sert la demande suivante : {r:?}");
    assert_eq!(
        bench.pids("exc").len(),
        1,
        "VM toujours vivante, jamais relancée"
    );
    assert!(alive(bench.pids("exc")[0]));
    server_responds(&bridge, "exc-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: BRIEF-PROD-1, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn failure_abrupt_exit_3() {
    let bench = Bench::new("exit");
    let bridge = start(bench.config()).await;
    launch_probe(&bench, &bridge, "exit-temoin").await;
    launch(&bridge, bench.definition("sortie", &[])).await;
    wait_ready(&bridge, "sortie").await;
    let prior = rss_kio();
    let first = bench.pids("sortie")[0];
    let r = create(
        &bridge,
        context(
            "pt-sortie",
            "/m-exit3/1",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(is_dead_vm(&r, "sortie"), "VmMorte attendue : {r:?}");
    let error = last_error(&bridge, "sortie");
    assert!(error.class_name.contains("VmMorte"), "{error:?}");
    assert!(
        error.message.contains("code 3"),
        "code de sortie 3 : {error:?}"
    );
    let state = wait_relaunch(&bench, &bridge, "sortie", 1).await;
    assert!(state.relaunches >= 1);
    assert!(!alive(first));
    let r = create(
        &bridge,
        context(
            "pt-sortie",
            "/ok{2}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "VM relancée et servie : {r:?}");
    assert!(bridge.counters().relaunches >= 1);
    server_responds(&bridge, "exit-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn failure_signal_kill_and_abort() {
    let bench = Bench::new("signal");
    let bridge = start(bench.config()).await;
    launch_probe(&bench, &bridge, "signal-temoin").await;
    launch(&bridge, bench.definition("signaux", &[])).await;
    wait_ready(&bridge, "signaux").await;
    let prior = rss_kio();
    for (n, (mode, signal)) in [("kill", "signal 9"), ("abort", "signal 6")]
        .iter()
        .enumerate()
    {
        let r = create(
            &bridge,
            context(
                "pt-signaux",
                &format!("/m-{mode}/{n}"),
                Vec::new(),
                Arc::new(Spy::default()),
            ),
        )
        .await;
        assert!(
            is_dead_vm(&r, "signaux"),
            "{mode} : VmMorte attendue : {r:?}"
        );
        let error = last_error(&bridge, "signaux");
        assert!(error.class_name.contains("VmMorte"), "{error:?}");
        assert!(
            error.message.contains(signal),
            "{mode} : {signal} : {error:?}"
        );
        wait_relaunch(&bench, &bridge, "signaux", n + 1).await;
    }
    let r = create(
        &bridge,
        context(
            "pt-signaux",
            "/ok{3}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    server_responds(&bridge, "signal-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: NSO-PYAPI-DELAI-02, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn failure_endless_loop_request_timeout() {
    let bench = Bench::new("boucle");
    let mut config = bench.config();
    config.request_timeout = Duration::from_secs(10);
    let bridge = start(config).await;
    launch_probe(&bench, &bridge, "boucle-temoin").await;
    launch(&bridge, bench.definition("boucle", &[])).await;
    wait_ready(&bridge, "boucle").await;
    let prior = rss_kio();
    let first = bench.pids("boucle")[0];
    let callback = bridge.callback_for("pt-boucle");
    let mut others = Vec::new();
    for i in 0..2 {
        let callback = callback.clone();
        let ctx = context(
            "pt-boucle",
            &format!("/m-lent/{i}"),
            Vec::new(),
            Arc::new(Spy::default()),
        );
        others.push(tokio::spawn(async move { callback.create(ctx).await }));
    }
    bench.wait_notes("boucle", "create", 2).await;
    let mut ctx = context(
        "pt-boucle",
        "/m-boucle/9",
        Vec::new(),
        Arc::new(Spy::default()),
    );
    ctx.timeout = Some(Duration::from_secs(1));
    let start = Instant::now();
    let r = create(&bridge, ctx).await;
    let duration = start.elapsed();
    match r {
        Err(ExternalCallbackError::TimeoutExceeded { timeout_ms }) => {
            assert_eq!(timeout_ms, 1000, "le plus court des deux délais l'emporte")
        }
        other => panic!("DelaiDepasse attendu : {other:?}"),
    }
    assert!(
        duration >= Duration::from_millis(900) && duration < Duration::from_secs(5),
        "délai de requête appliqué : {duration:?}"
    );
    for (i, t) in others.into_iter().enumerate() {
        let r = match tokio::time::timeout(Duration::from_secs(8), t).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => panic!("tâche {i} : {e}"),
            Err(_) => panic!("demande en attente {i} bloquée"),
        };
        assert!(
            is_dead_vm(&r, "boucle"),
            "les autres demandes reçoivent VmMorte : {r:?}"
        );
    }
    assert!(start.elapsed() < Duration::from_secs(9), "aucun blocage");
    wait_dead(&[first], Duration::from_secs(5)).await;
    wait_relaunch(&bench, &bridge, "boucle", 1).await;
    let r = create(
        &bridge,
        context(
            "pt-boucle",
            "/ok{3}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    let c = bridge.counters();
    assert!(c.exceeded_timeouts >= 1 && c.relaunches >= 1, "{c:?}");
    server_responds(&bridge, "boucle-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: NSO-PYAPI-DELAI-01
#[tokio::test(flavor = "multi_thread")]
async fn failure_vm_never_says_hello() {
    let bench = Bench::new("muet");
    let mut config = bench.config();
    config.connection_timeout = Duration::from_secs(1);
    config.failures_before_failed = 1;
    let bridge = start(config).await;
    launch_probe(&bench, &bridge, "muet-temoin").await;
    let prior = rss_kio();
    let start = Instant::now();
    let r = tokio::time::timeout(
        LIMIT,
        bridge.launch_vm(bench.definition("muet", &["demarrage=muet"])),
    )
    .await
    .unwrap_or_else(|_| panic!("launch_vm bloqué"));
    let duration = start.elapsed();
    match r {
        Err(CompatError::VmStartup { vm, .. }) => assert_eq!(vm, "muet"),
        other => panic!("VmDemarrage attendu : {other:?}"),
    }
    assert!(
        duration >= Duration::from_millis(900) && duration < Duration::from_secs(8),
        "délai de connexion appliqué : {duration:?}"
    );
    let pids = bench.pids("muet");
    assert_eq!(pids.len(), 1);
    wait_dead(&pids, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(bench.pids("muet").len(), 1, "aucune relance après EnEchec");
    server_responds(&bridge, "muet-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: BRIEF-PERF-8, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn failure_memory_endless_vm_limit() {
    let bench = Bench::new("memoire");

    // En dessous du minimum (512 Mio) : refus net, aucune VM lancée.
    let mut too_small = bench.config();
    too_small.max_memory_mib = Some(256);
    if let Ok(bridge) = PythonBridge::start(too_small).await {
        let r = bridge.launch_vm(bench.definition("mem-petit", &[])).await;
        assert!(
            matches!(r, Err(CompatError::VmStartup { .. })),
            "256 Mio refusés : {r:?}"
        );
        assert!(bench.pids("mem-petit").is_empty());
        bridge.stop().await;
    }

    let mut config = bench.config();
    config.max_memory_mib = Some(512);
    let bridge = start(config).await;
    launch_probe(&bench, &bridge, "mem-temoin").await;
    launch(&bridge, bench.definition("memoire", &[])).await;
    wait_ready(&bridge, "memoire").await;
    let prior = rss_kio();
    let r = create(
        &bridge,
        context(
            "pt-memoire",
            "/m-memoire/1",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    match &r {
        Err(ExternalCallbackError::Exception { class_name, .. }) => assert_eq!(class_name, "MemoryError"),
        Err(ExternalCallbackError::VmDead { vm }) => assert_eq!(vm, "memoire"),
        other => panic!("MemoryError ou VmMorte attendu : {other:?}"),
    }
    assert!(
        bench.notes_of("memoire", "memoire_sans_limite").is_empty(),
        "la VM a pu dépasser sa limite de 512 Mio"
    );
    for n in bench.notes_of("memoire", "memoire_erreur") {
        let mib: u64 = n[0].parse().unwrap_or(u64::MAX);
        assert!(mib <= 512, "allocation arrêtée sous la limite : {mib} Mio");
    }
    server_responds(&bridge, "mem-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: BRIEF-TEST-7, BRIEF-PROD-1
#[tokio::test(flavor = "multi_thread")]
async fn failure_malformed_message_or_unknown_response() {
    let bench = Bench::new("malforme");
    let mut config = bench.config();
    config.max_message_size = 1 << 20;
    let bridge = start(config).await;
    launch_probe(&bench, &bridge, "mal-temoin").await;
    launch(
        &bridge,
        bench.definition(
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
    wait_ready(&bridge, "malforme").await;
    let prior = rss_kio();
    let case = [
        "réponse à une demande inconnue",
        "réponse en double",
        "octets mal formés",
        "message énorme",
    ];
    for (n, what) in case.iter().enumerate() {
        let r = create(
            &bridge,
            context(
                "pt-malforme",
                &format!("/cas{{{n}}}"),
                Vec::new(),
                Arc::new(Spy::default()),
            ),
        )
        .await;
        if n != 1 {
            assert!(
                matches!(
                    r,
                    Err(ExternalCallbackError::Protocol { .. } | ExternalCallbackError::VmDead { .. })
                ),
                "{what} : ProtocolePont attendu : {r:?}"
            );
        }
        let old = bench.pids("malforme")[n];
        bench.wait_notes("malforme", "pid", n + 2).await;
        wait_dead(&[old], Duration::from_secs(5)).await;
        if n <= 1 {
            let error = last_error(&bridge, "malforme");
            assert!(error.class_name.contains("Protocole"), "{what} : {error:?}");
        }
        wait_ready(&bridge, "malforme").await;
    }
    let r = create(
        &bridge,
        context(
            "pt-malforme",
            "/cas{4}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "VM relancée et saine : {r:?}");
    assert!(bridge.counters().relaunches >= 4);
    server_responds(&bridge, "mal-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: NSO-PYAPI-LOG-05, BRIEF-PERF-8
#[tokio::test(flavor = "multi_thread")]
async fn failure_standard_output_flooded() {
    let bench = Bench::new("inonde");
    let mut config = bench.config();
    config.max_log_line_size = 256;
    config.max_log_throughput = 50;
    let bridge = start(config).await;
    launch_probe(&bench, &bridge, "inonde-temoin").await;
    let prior = rss_kio();
    let start = Instant::now();
    launch(&bridge, bench.definition("inonde", &["sortie=inonder"])).await;
    wait_ready(&bridge, "inonde").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let r = create(
        &bridge,
        context(
            "pt-inonde",
            "/i{1}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "la VM inondée répond toujours : {r:?}");
    server_responds(&bridge, "inonde-temoin").await;
    bench.wait_notes("inonde", "inondation_finie", 1).await;
    let seconds = start.elapsed().as_secs() + 2;
    let j = log();
    let lines: Vec<&str> = j.lines().filter(|l| l.contains("vm:inonde:")).collect();
    assert!(
        (lines.len() as u64) <= 50 * seconds * 2,
        "débit du journal borné : {} lignes en {seconds} s",
        lines.len()
    );
    let long = lines
        .iter()
        .find(|l| l.contains("LONGUE-AVANT-"))
        .unwrap_or_else(|| panic!("ligne longue absente du journal"));
    assert!(
        long.contains('\u{2026}'),
        "ligne tronquée et marquée : {long}"
    );
    assert!(!j.contains(&"z".repeat(257)), "ligne bornée à 256 octets");
    assert!(!j.contains(&"G".repeat(257)), "ligne géante bornée");
    assert_eq!(
        bench.pids("inonde").len(),
        1,
        "ni la VM ni le serveur ne se bloquent"
    );
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: BRIEF-TEST-6, NSO-PYAPI-VM-08
#[tokio::test(flavor = "multi_thread")]
async fn failure_crash_loop_at_startup() {
    let bench = Bench::new("crash");
    let mut config = bench.config();
    config.waiting_relaunch_initial = Duration::from_millis(300);
    config.waiting_relaunch_max = Duration::from_secs(2);
    config.failures_before_failed = 5;
    let bridge = start(config).await;
    launch_probe(&bench, &bridge, "crash-temoin").await;
    let prior = rss_kio();
    let r = tokio::time::timeout(
        LIMIT,
        bridge.launch_vm(bench.definition("crash", &["demarrage=crash"])),
    )
    .await
    .unwrap_or_else(|_| panic!("launch_vm bloqué"));
    assert!(matches!(r, Err(CompatError::VmStartup { .. })), "{r:?}");
    let state = wait_status(&bridge, "crash", VmStatus::InFailure, Duration::from_secs(25)).await;
    assert!(state.last_error.is_some());
    let n = bench.pids("crash").len();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let instants: Vec<f64> = bench
        .notes_of("crash", "pid")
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
    let in_5_s = instants.iter().filter(|t| **t - instants[0] <= 5.0).count();
    assert!(
        in_5_s <= 6,
        "aucune boucle folle : {in_5_s} lancements en 5 s"
    );
    assert_eq!(
        state_of(&bridge, "crash").map(|e| e.status),
        Some(VmStatus::InFailure)
    );
    server_responds(&bridge, "crash-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: BRIEF-TEST-6, NSO-PYAPI-DELAI-04
#[tokio::test(flavor = "multi_thread")]
async fn failure_bridge_stop_without_orphaned_vm() {
    let bench = Bench::new("abandon");
    let bridge = start(bench.config()).await;
    launch(&bridge, bench.definition("abandon-a", &[])).await;
    launch(&bridge, bench.definition("abandon-b", &[])).await;
    wait_ready(&bridge, "abandon-a").await;
    wait_ready(&bridge, "abandon-b").await;
    let prior = rss_kio();
    let mut tasks = Vec::new();
    for vm in ["abandon-a", "abandon-b"] {
        for i in 0..2 {
            let callback = bridge.callback_for(&format!("pt-{vm}"));
            let ctx = context(
                &format!("pt-{vm}"),
                &format!("/m-lent/{i}"),
                Vec::new(),
                Arc::new(Spy::default()),
            );
            tasks.push(tokio::spawn(async move { callback.create(ctx).await }));
        }
    }
    bench.wait_notes("abandon-a", "create", 2).await;
    bench.wait_notes("abandon-b", "create", 2).await;
    let pids: Vec<u32> = ["abandon-a", "abandon-b"]
        .iter()
        .flat_map(|vm| bench.pids(vm))
        .collect();
    let start = Instant::now();
    drop(bridge);
    for (i, t) in tasks.into_iter().enumerate() {
        let r = match tokio::time::timeout(Duration::from_secs(10), t).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => panic!("tâche {i} : {e}"),
            Err(_) => panic!("demande {i} pendante après l'abandon du pont"),
        };
        assert!(r.is_err(), "demande {i} close en erreur : {r:?}");
    }
    assert!(start.elapsed() < Duration::from_secs(10));
    wait_dead(&pids, Duration::from_secs(5)).await;
    memory_bounded(prior);
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn failure_process_children_stopped_with_vm() {
    let bench = Bench::new("enfants");
    let bridge = start(bench.config()).await;
    launch_probe(&bench, &bridge, "enfants-temoin").await;
    let id = launch(&bridge, bench.definition("parent", &["enfants=2"])).await;
    wait_ready(&bridge, "parent").await;
    let prior = rss_kio();
    let children: Vec<u32> = bench
        .notes_of("parent", "enfant")
        .iter()
        .filter_map(|n| n[0].parse().ok())
        .collect();
    assert_eq!(children.len(), 2);
    assert!(children.iter().all(|p| alive(*p)));
    let r = create(
        &bridge,
        context(
            "pt-parent",
            "/m-exit3/1",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(is_dead_vm(&r, "parent"), "{r:?}");
    wait_dead(&children, Duration::from_secs(5)).await;

    wait_relaunch(&bench, &bridge, "parent", 1).await;
    let seconds: Vec<u32> = bench
        .notes_of("parent", "enfant")
        .iter()
        .skip(2)
        .filter_map(|n| n[0].parse().ok())
        .collect();
    assert_eq!(seconds.len(), 2);
    tokio::time::timeout(LIMIT, bridge.stop_vm(&id))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    let mut all = seconds.clone();
    all.extend(bench.pids("parent"));
    wait_dead(&all, Duration::from_secs(5)).await;
    server_responds(&bridge, "enfants-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: BRIEF-TEST-6, NSO-PYAPI-VM-06
#[tokio::test(flavor = "multi_thread")]
async fn failure_outage_callback_flow_during_create() {
    let bench = Bench::new("coupure");
    let bridge = start(bench.config()).await;
    launch_probe(&bench, &bridge, "coupure-temoin").await;
    launch(&bridge, bench.definition("coupure", &[])).await;
    wait_ready(&bridge, "coupure").await;
    let prior = rss_kio();
    let first = bench.pids("coupure")[0];
    let start = Instant::now();
    let r = create(
        &bridge,
        context(
            "pt-coupure",
            "/m-couper/1",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(
        matches!(
            r,
            Err(ExternalCallbackError::VmDead { .. } | ExternalCallbackError::Protocol { .. })
        ),
        "VmMorte ou ProtocolePont : {r:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "erreur sans wait le délai de requête"
    );
    wait_dead(&[first], Duration::from_secs(5)).await;
    wait_relaunch(&bench, &bridge, "coupure", 1).await;
    let r = create(
        &bridge,
        context(
            "pt-coupure",
            "/ok{2}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    server_responds(&bridge, "coupure-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn failure_state_directory_not_writable() {
    let bench = Bench::new("lecture");
    let config = bench.config();
    let state = config.state_directory.clone();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o500)).unwrap_or_else(|e| panic!("{e}"));
    let state_name = state.display().to_string();
    match PythonBridge::start(config.clone()).await {
        Err(e) => assert!(
            matches!(
                e,
                CompatError::Io { .. } | CompatError::VmStartup { .. }
            ) && format!("{e} {e:?}").contains(&state_name),
            "l'erreur nomme le répertoire : {e:?}"
        ),
        Ok(bridge) => {
            match bridge.launch_vm(bench.definition("lecture", &[])).await {
                Err(CompatError::VmStartup { reason, .. }) => {
                    assert!(reason.contains(&state_name), "raison : {reason}")
                }
                other => panic!("VmDemarrage attendu : {other:?}"),
            }
            bridge.stop().await;
        }
    }
    assert!(bench.pids("lecture").is_empty(), "aucune VM lancée");
    assert!(!config.directory_bridge().join("lecture.sock").exists());

    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap_or_else(|e| panic!("{e}"));
    let bridge = start(config).await;
    launch(&bridge, bench.definition("lecture", &[])).await;
    wait_ready(&bridge, "lecture").await;
    let r = create(
        &bridge,
        context(
            "pt-lecture",
            "/l{1}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "le pont est utilisable après correction : {r:?}");
    bridge.stop().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn failure_python_missing() {
    let bench = Bench::new("introuvable");
    let mut config = bench.config();
    config.failures_before_failed = 3;
    let bridge = start(config).await;
    launch_probe(&bench, &bridge, "intr-temoin").await;
    let prior = rss_kio();
    let mut def = bench.definition("introuvable", &[]);
    if let Some(c) = def.command.as_mut() {
        c[0] = "/nexiste-pas-nos612/python3-nos-absent".to_owned();
    }
    let r = tokio::time::timeout(LIMIT, bridge.launch_vm(def))
        .await
        .unwrap_or_else(|_| panic!("launch_vm bloqué"));
    match r {
        Err(CompatError::VmStartup { vm, reason }) => {
            assert_eq!(vm, "introuvable");
            assert!(reason.contains("python3-nos-absent"), "raison : {reason}");
        }
        other => panic!("VmDemarrage attendu : {other:?}"),
    }
    wait_status(
        &bridge,
        "introuvable",
        VmStatus::InFailure,
        Duration::from_secs(20),
    )
    .await;
    server_responds(&bridge, "intr-temoin").await;
    memory_bounded(prior);
    bridge.stop().await;
}
