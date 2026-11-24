//! Locked tests of WP612T: gRPC bridge between the server and a Python VM, normal exchanges.
//!
//! Contract: proposal WP601 § 6 (`agentwork/proposals/contrats/WP601-contrat-j6-compat.md`) and
//! `crates/nos-compat/proto/python_bridge.proto`. The test VMs are small Python scripts written by these
//! tests in a temporary folder; they only use the gRPC stubs `ncs._proto` (WP602) and are launched
//! by `DefinitionVm::command`. The tests require `python3` with `grpcio` and `protobuf`: if they are missing, the
//! test fails with an explicit message.
//!
//! Observation: each VM writes "notes" (one `key<TAB>value...` line per event) into a file
//! in the temporary folder; the server log is captured by a global `tracing` subscriber; the calls from
//! the VM to the transaction arrive in a spy that implements `ServiceTransactionAccess`.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nos_compat::errors::CompatError;
use nos_compat::meta_package::CallbackModel;
use nos_compat::python_bridge::{
    CdbChange, ConfigBridge, DefinitionVm, IdVm, PythonBridge, PythonComponent, VERSION_PROTOCOL,
    VmComponentStatus, VmState, VmStatus,
};
use nos_services::errors::ServiceError;
use nos_services::servicepoint::{
    CallbackCapabilities, CallbackContext, CallbackResult, ExternalCallbackError, FutureCallback,
    KeyBatch, NodeDescription, NodeKind, Properties, ServiceTransactionAccess, TemplateParameters,
};

// ================================================================== test VM script

/// Test VM: talks to the bridge through the gRPC stubs of `ncs._proto`; no NSO code. Arguments:
/// the notes file, then options `key=value` (`key@<n>=value`: only for the nth launch, counting from 0).
/// The behavior of a `create` comes from option `create`, or from the service path `/m-<mode>/...`.
const SCRIPT_VM: &str = r##"# Test VM of WP612T, written by the tests (never delivered).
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
stub = pbg.ServerStub(canal)


def ctx(tx=0, tp=""):
    return pb.Context(vm=VM, transaction=tx, traceparent=tp)


def appeler(nom, demande, delai=60):
    try:
        r = getattr(stub, nom)(demande, metadata=META, timeout=delai)
    except grpc.RpcError as e:
        return None, "grpc:" + e.code().name
    if "error" in r.DESCRIPTOR.fields_by_name:
        return r, str(r.error.code)
    return r, "0"


_rep, _code = appeler(
    "Hello",
    pb.BonjourDemande(
        version_protocole=int(opt("version", "1")),
        vm=VM,
        packages=[p for p in opt("paquets").split(",") if p],
    ),
    delai=30,
)
if _rep is None:
    noter("bonjour", _code)
    dormir_toujours()
noter(
    "bonjour", _code, _rep.delai_nouvelle_session_ms, _rep.delai_requete_ms, _rep.delai_arret_ms,
    _rep.max_simultaneous_callbacks, _rep.modele_rappel_demande, _rep.modele_rappel_effectif,
    _rep.max_log_line_size, _rep.delai_ouverture_flux_ms, _rep.periode_surveillance_parent_ms,
    _rep.emulated_ncs_version,
)
for _c in _rep.components:
    noter("composant", _c.package, _c.component, _c.class_name, _c.startup_phase)
if _code != "0":
    dormir_toujours()
if opt("apres_bonjour") == "crash":
    time.sleep(0.3)
    os._exit(1)

for _spec in [s for s in opt("points", "pt-%s:paquet.Service:0:0" % VM).split(";") if s]:
    _point, _classe, _pre, _post = _spec.split(":")
    _r, _c = appeler(
        "RecordPoint",
        pb.EnregistrerPointDemande(
            context=ctx(), point=_point, class_name=_classe,
            pre_modification=(_pre == "1"), post_modification=(_post == "1"),
        ),
    )
    noter("point", _point, _c)

for _spec in [s for s in opt("cdb").split(";") if s]:
    _path, _classe, _priorite, _oper = _spec.split("|")
    _r, _c = appeler(
        "RecordCdbSubscriber",
        pb.DemandeAbonnementCdb(
            context=ctx(), keypath=_path, class_name=_classe,
            priority=int(_priorite), operational=(_oper == "1"),
        ),
    )
    noter("cdb_subscriber", _path, _c)

_STATUTS = {"ok": pb.COMPONENT_STATUS_STARTS, "echec": pb.COMPONENT_STATUS_IN_FAILURE}
for _spec in [s for s in opt("composants").split(";") if s]:
    _paquet, _composant, _classe, _statut = _spec.split(":")
    _d = pb.EtatComposantDemande(
        context=ctx(), package=_paquet, component=_composant, class_name=_classe, status=_STATUTS[_statut]
    )
    if _statut == "echec":
        _d.last_error.CopyFrom(pb.ErreurPont(
            code=pb.CODE_ERREUR_EXCEPTION, class_name="RuntimeError", message="setup a echoue",
            trace='Traceback (most recent call last):\n  File "main.py", line 2, in setup\nRuntimeError: setup a echoue',
        ))
    _r, _c = appeler("ComponentState", _d)
    noter("etat_composant", _composant, _c)

if opt("session") == "1":
    _t0 = time.time()
    _r, _c = appeler(
        "OpenSession",
        pb.OuvrirSessionDemande(context=ctx(), user="admin", nom_contexte="system", groups=["admin"]),
    )
    noter("session", _c, _r.session if _r is not None else 0, int((time.time() - _t0) * 1000))

ENVOI = queue.Queue()
FIN = object()
RESTER = [False]
EN_VOL = [0]
VERROU_VOL = threading.Lock()


def _requetes():
    yield pb.MessageVm(opening=pb.OuvertureFlux(vm=VM)).SerializeToString()
    while True:
        m = ENVOI.get()
        if m is FIN:
            return
        yield m


def repondre_ok(idd, props):
    ENVOI.put(pb.MessageVm(response=pb.ReponseRappel(
        id_demande=idd,
        success=pb.SuccesRappel(properties=[pb.Propriete(name=n, value=v) for n, v in props]),
    )).SerializeToString())


def repondre_erreur(idd, classe, message, trace):
    ENVOI.put(pb.MessageVm(response=pb.ReponseRappel(
        id_demande=idd,
        error=pb.ErreurPont(code=pb.CODE_ERREUR_EXCEPTION, class_name=classe, message=message, trace=trace),
    )).SerializeToString())


def appels(idd, d, tx, tp):
    r, c = appeler("OpenSession", pb.OuvrirSessionDemande(context=ctx(0, tp), user="admin", nom_contexte="system"))
    session = r.session if r is not None else 0
    noter("session", c, session)
    r, c = appeler(
        "OpenTransaction",
        pb.OuvrirTransactionDemande(context=ctx(tx, tp), session=session, rattachee_a=tx, mode=pb.MODE_ECRITURE),
    )
    t = r.transaction if (r is not None and r.transaction != 0) else tx
    noter("attache", c, t)
    r, c = appeler("Read", pb.LireDemande(context=ctx(t, tp), path="/ex:l"))
    noter("lire", c, r.present if r is not None else "", r.value if r is not None else "")
    _r, c = appeler("Write", pb.EcrireDemande(context=ctx(t, tp), path="/ex:w", value="9"))
    noter("ecrire", c)
    r, c = appeler("Exists", pb.ExisteDemande(context=ctx(t, tp), path="/ex:e"))
    noter("existe", c, r.exists if r is not None else "")
    r, c = appeler("ListKeys", pb.ListerClesDemande(context=ctx(t, tp), path="/ex:liste", batch_size=10))
    noter("cles", c, r.sequence if r is not None else "", *(["|".join(k.values) for k in r.keys] if r is not None else []))
    r, c = appeler("Schema", pb.SchemaDemande(context=ctx(t, tp), path="/ex:liste"))
    noter("schema", c, r.node.name if r is not None else "", r.node.kind if r is not None else "",
          *(list(r.node.keys) if r is not None else []))
    _r, c = appeler(
        "ApplyTemplate",
        pb.AppliquerTemplateDemande(context=ctx(t, tp), name="tpl-1", variables=[pb.Propriete(name="V", value="'x'")], flags=3),
    )
    noter("template", c)
    _r, c = appeler(
        "Log",
        pb.JournalDemande(context=ctx(t, tp), level=pb.LEVEL_INFO, component="paquet-appels", message="journal-pendant-create"),
    )
    noter("journal", c)
    _r, c = appeler("Read", pb.LireDemande(context=ctx(tx + 7777, tp), path="/ex:interdit"))
    noter("tx_faux", c)
    _r, c = appeler("CloseTransaction", pb.FermerTransactionDemande(context=ctx(t, tp)))
    noter("fermer_tx", c)
    repondre_ok(idd, [("fini", "oui")])
    time.sleep(0.5)
    _r, c = appeler("Read", pb.LireDemande(context=ctx(tx, tp), path="/ex:apres"))
    noter("tx_finie", c)


def traiter(msg):
    idd = msg.id_demande
    if msg.WhichOneof("body") != "create":
        repondre_ok(idd, [])
        return
    d = msg.create
    tx = d.context.transaction
    tp = d.context.traceparent
    champs = []
    for p in d.properties:
        champs += [p.name, p.value]
    noter("create", idd, d.point, d.service_path, tx, tp, d.timeout_ms, *champs)
    mode = opt("create", "ok")
    if d.service_path.startswith("/m-"):
        mode = d.service_path[3:].split("/")[0]
    entree = [(p.name, p.value) for p in d.properties]
    if mode == "ok":
        repondre_ok(idd, entree + [("vm", VM), ("chemin", d.service_path)])
    elif mode == "ecritures":
        _r, c1 = appeler("Write", pb.EcrireDemande(context=ctx(tx, tp), path="/ex:a{1}/b", value="un"))
        _r, c2 = appeler("Write", pb.EcrireDemande(context=ctx(tx, tp), path="/ex:a{1}/c", value="deux"))
        noter("ecritures", c1, c2)
        repondre_ok(idd, [("cle-1", "valeur 1"), ("cle-2", "\u00e9=2"), ("vide", "")])
    elif mode == "appels":
        appels(idd, d, tx, tp)
    elif mode == "paralleles":
        with VERROU_VOL:
            EN_VOL[0] += 1
            noter("en_vol", EN_VOL[0])
        time.sleep(0.15)
        _r, c = appeler("Write", pb.EcrireDemande(context=ctx(tx, tp), path="/r", value=d.service_path))
        with VERROU_VOL:
            EN_VOL[0] -= 1
        repondre_ok(idd, entree + [("chemin", d.service_path), ("ecrire", c)])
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
        _r, c = appeler("Read", pb.LireDemande(context=ctx(tx, tp), path="/ex:lent"))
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
    noter("arret", msg.id_demande, msg.stop.timeout_ms)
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
    appeler("Log", pb.JournalDemande(context=ctx(), level=pb.LEVEL_WARNING, component="paquet-journal", message="JOURNAL-RPC-MARQUE"))
    appeler("Log", pb.JournalDemande(context=ctx(), level=pb.LEVEL_INFO, component="paquet-journal", message="JOURNAL-LONG-" + "y" * 5000))
    appeler("Log", pb.JournalDemande(context=ctx(), level=pb.LEVEL_INFO, component="paquet-journal", message="CTL-\x1b[31m\x00\r-MARQUE"))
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
    "/nos.pont.v1.Server/Callbacks",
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
        if _msg.WhichOneof("body") == "stop":
            traiter_arret(_msg)
        elif _msg.WhichOneof("body") == "cdb_changes":
            for _change in _msg.cdb_changes.changes:
                noter("cdb_change", _change.keypath, _change.operation,
                      _change.old_value if _change.has_old_value else "",
                      _change.new_value if _change.has_new_value else "")
            ENVOI.put(pb.MessageVm(response=pb.ReponseRappel(
                id_demande=_msg.id_demande, success=pb.SuccesRappel()
            )).SerializeToString())
        else:
            threading.Thread(target=traiter, args=(_msg,), daemon=True).start()
except grpc.RpcError as _e:
    noter("flux_erreur", _e.code().name)
noter("flux_ferme")
if RESTER[0]:
    dormir_toujours()
os._exit(0)
"##;

/// Intruder process: calls a VM's socket without a token, then
/// with the given tokens. Writes `attempt<TAB>code` to its standard output.
const INTRUDER_SCRIPT: &str = r##"# Intruder of WP612T, written by the tests (never delivered).
import sys
import grpc
from ncs._proto import pont_python_pb2 as pb
from ncs._proto import pont_python_pb2_grpc as pbg

adresse = sys.argv[1]
vm = sys.argv[2]
jetons = sys.argv[3:]
cible = adresse if adresse.startswith("unix:") else "unix:" + adresse
stub = pbg.ServerStub(
    grpc.insecure_channel(cible, options=[("grpc.default_authority", "localhost")])
)


def essai(nom, f):
    try:
        f()
        print(nom + "\tOK", flush=True)
    except grpc.RpcError as e:
        print(nom + "\t" + e.code().name, flush=True)


essai("bonjour-sans", lambda: stub.Hello(pb.BonjourDemande(version_protocole=1, vm=vm), timeout=10))
essai("lire-sans", lambda: stub.Read(pb.LireDemande(context=pb.Context(vm=vm), path="/ex:intrus"), timeout=10))
for i, j in enumerate(jetons):
    m = (("nos-jeton", j),)
    essai("bonjour-%d" % i, lambda m=m: stub.Hello(pb.BonjourDemande(version_protocole=1, vm=vm), metadata=m, timeout=10))
    essai("lire-%d" % i, lambda m=m: stub.Read(pb.LireDemande(context=pb.Context(vm=vm), path="/ex:intrus"), metadata=m, timeout=10))
    essai("point-%d" % i, lambda m=m: stub.RecordPoint(pb.EnregistrerPointDemande(context=pb.Context(vm=vm), point="pt-intrus", class_name="x.Y"), metadata=m, timeout=10))
"##;

// ================================================================== Python environment

/// The test Python: absolute program and folders to put in `python_bridge_paths`.
struct EnvPython {
    program: String,
    paths: Vec<PathBuf>,
}

/// Finds `python3` with `grpcio` and `protobuf`; fails with an explicit message otherwise (never `ignore`).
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
                panic!("python3 is required by the bridge tests (documented test environment) : {e}")
            });
        assert!(
            output.status.success(),
            "python3 must be able to import grpcio and protobuf (human action: pip install --user grpcio protobuf) : {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        assert!(lines.len() >= 4, "unexpected python3 output: {text}");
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

// ================================================================== server log capture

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

/// Global subscriber (once per process): the bridge logs from its own tasks.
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

// ================================================================== temporary folder and testbed

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Folder {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("nos612-{}-{n}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap_or_else(|e| panic!("temporary folder {} : {e}", p.display()));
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
    intruder: PathBuf,
}

impl Bench {
    fn new(label: &str) -> Bench {
        let _ = env_python();
        let _ = capture();
        let folder = Folder::new(label);
        let script = folder.0.join("vm_test.py");
        let intruder = folder.0.join("intrus.py");
        fs::write(&script, SCRIPT_VM).unwrap_or_else(|e| panic!("writing the script: {e}"));
        fs::write(&intruder, INTRUDER_SCRIPT)
            .unwrap_or_else(|e| panic!("writing the intruder: {e}"));
        fs::create_dir_all(folder.0.join("etat")).unwrap_or_else(|e| panic!("state folder: {e}"));
        Bench {
            folder,
            script,
            intruder,
        }
    }

    fn root(&self) -> &Path {
        &self.folder.0
    }

    /// Short settings for the tests (never the defaults).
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

    /// A test VM: package `package-<vm>`, point `point-<vm>` (unless option `points`).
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
        text.lines()
            .map(|l| l.split('\t').map(unescape).collect())
            .collect()
    }

    /// The fields (after the key) of each `key` note of the VM, in order.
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

    /// Environment value seen by each launch of the VM.
    fn env_of(&self, vm: &str, key: &str) -> Vec<String> {
        self.notes_of(vm, "envval")
            .into_iter()
            .filter(|n| n.first().map(String::as_str) == Some(key))
            .map(|n| n.get(1).cloned().unwrap_or_default())
            .collect()
    }

    /// Waits for at least `n` `key` notes (30 s at most).
    async fn wait_notes(&self, vm: &str, key: &str, n: usize) -> Vec<Vec<String>> {
        let start = Instant::now();
        loop {
            let v = self.notes_of(vm, key);
            if v.len() >= n {
                return v;
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the VM {vm} did not write {n} note(s) « {key} » in 30 s; notes: {:?}",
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

// ================================================================== transaction spy

/// Service transaction as seen by the bridge: records each relayed call.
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

    fn calls(&self) -> Vec<String> {
        self.calls.lock().map(|a| a.clone()).unwrap_or_default()
    }

    fn writes(&self) -> Vec<(String, String)> {
        self.writes.lock().map(|a| a.clone()).unwrap_or_default()
    }
}

/// Notes the moment the slow `read` is abandoned (future dropped).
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

// ================================================================== helpers

const LIMIT: Duration = Duration::from_secs(30);

fn properties(pairs: &[(&str, &str)]) -> Properties {
    pairs
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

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
        Ok(Err(e)) => panic!("start failed: {e:?}"),
        Err(_) => panic!("start blocked for more than 30 s"),
    }
}

async fn launch(bridge: &PythonBridge, definition: DefinitionVm) -> IdVm {
    let name = definition.name.clone();
    match tokio::time::timeout(LIMIT, bridge.launch_vm(definition)).await {
        Ok(Ok(id)) => id,
        Ok(Err(e)) => panic!("launch_vm({name}) failed: {e:?}"),
        Err(_) => panic!("launch_vm({name}) blocked for more than 30 s"),
    }
}

async fn create(
    bridge: &PythonBridge,
    ctx: CallbackContext,
) -> Result<CallbackResult, ExternalCallbackError> {
    let callback = bridge.callback_for(&ctx.point);
    match tokio::time::timeout(LIMIT, callback.create(ctx)).await {
        Ok(r) => r,
        Err(_) => panic!("create blocked for more than 30 s"),
    }
}

fn state_of(bridge: &PythonBridge, vm: &str) -> Option<VmState> {
    bridge.vms_state().into_iter().find(|e| e.id.name() == vm)
}

/// Waits for the VM to reach the wanted status (at most `limit`).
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
            "the VM {vm} is not {status:?} after {limit:?}: {:?}",
            state_of(bridge, vm)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_ready(bridge: &PythonBridge, vm: &str) -> VmState {
    wait_status(bridge, vm, VmStatus::Ready, Duration::from_secs(20)).await
}

/// True as long as the process exists and is not a zombie.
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
            "processes still alive after {limit:?}: {:?}",
            pids.iter().filter(|p| alive(**p)).collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn component(package: &str, name: &str, class_name: &str) -> PythonComponent {
    PythonComponent {
        package: package.to_owned(),
        component: name.to_owned(),
        class_name: class_name.to_owned(),
        startup_phase: None,
    }
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Launches the intruder (another process) against a socket; returns (attempt, gRPC code).
async fn intruder(
    bench: &Bench,
    address: &str,
    vm: &str,
    tokens: &[&str],
) -> Vec<(String, String)> {
    let py = env_python();
    let pythonpath = py
        .paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(":");
    let mut cmd = tokio::process::Command::new(&py.program);
    cmd.arg("-B")
        .arg(&bench.intruder)
        .arg(address)
        .arg(vm)
        .args(tokens)
        .env_clear()
        .env("PYTHONPATH", pythonpath)
        .env("LANG", "C.UTF-8")
        .kill_on_drop(true);
    let output = match tokio::time::timeout(LIMIT, cmd.output()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => panic!("launch of the intruder: {e}"),
        Err(_) => panic!("intruder blocked for more than 30 s"),
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .collect()
}

/// Trace identifier (32 hex digits) of a well-formed W3C `traceparent`.
fn trace_id(tp: &str) -> Option<String> {
    let p: Vec<&str> = tp.split('-').collect();
    let hex_text = |s: &str, n: usize| s.len() == n && s.chars().all(|c| c.is_ascii_hexdigit());
    if p.len() == 4
        && hex_text(p[0], 2)
        && hex_text(p[1], 32)
        && hex_text(p[2], 16)
        && hex_text(p[3], 2)
    {
        Some(p[1].to_owned())
    } else {
        None
    }
}

fn inodes_tcp_listen() -> HashSet<u64> {
    let mut s = HashSet::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(t) = fs::read_to_string(f) else {
            continue;
        };
        for l in t.lines().skip(1) {
            let c: Vec<&str> = l.split_whitespace().collect();
            if c.len() > 9
                && c[3] == "0A"
                && let Ok(i) = c[9].parse()
            {
                s.insert(i);
            }
        }
    }
    s
}

fn inodes_sockets(pid: &str) -> HashSet<u64> {
    let mut s = HashSet::new();
    if let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for e in entries.flatten() {
            if let Ok(target) = fs::read_link(e.path()) {
                let t = target.to_string_lossy().into_owned();
                if let Some(i) = t
                    .strip_prefix("socket:[")
                    .and_then(|r| r.strip_suffix(']'))
                    .and_then(|r| r.parse().ok())
                {
                    s.insert(i);
                }
            }
        }
    }
    s
}

// ================================================================== tests

// exigence: NSO-PYAPI-VM-07, NSO-PYAPI-VM-04
#[tokio::test(flavor = "multi_thread")]
async fn vm_ready_after_hello_and_callbacks() {
    let bench = Bench::new("prete");
    let mut config = bench.config();
    config.request_timeout = Duration::from_secs(21);
    config.stop_timeout = Duration::from_millis(1500);
    let bridge = start(config).await;
    let mut def = bench.definition(
        "prete",
        &["composants=paquet-prete:c1:pa.main.C1:ok;paquet-prete:c2:pa.main.C2:ok"],
    );
    def.components = vec![
        component("paquet-prete", "c1", "pa.main.C1"),
        component("paquet-prete", "c2", "pa.main.C2"),
    ];
    let id = launch(&bridge, def).await;
    assert_eq!(id.name(), "prete");
    let state = wait_status(&bridge, "prete", VmStatus::Ready, Duration::from_secs(3)).await;
    assert_eq!(state.packages, vec!["paquet-prete".to_owned()]);
    assert_eq!(state.relaunches, 0);
    assert!(state.last_error.is_none(), "{state:?}");
    let hello = bench.wait_notes("prete", "bonjour", 1).await[0].clone();
    assert_eq!(hello[0], "0", "Hello accepted: {hello:?}");
    assert_eq!(hello[2], "21000", "delai_requete_ms passed on");
    assert_eq!(hello[3], "1500", "delai_arret_ms passed on");
    assert_eq!(hello[4], "8", "rappels_simultanes_max passed on");
    assert_eq!(hello[10], "6.1.21", "emulated NSO version");
    let components = bench.notes_of("prete", "composant");
    assert_eq!(
        components,
        vec![
            vec!["paquet-prete", "c1", "pa.main.C1", ""],
            vec!["paquet-prete", "c2", "pa.main.C2", ""],
        ],
        "components returned in the order of DefinitionVm::composants"
    );
    assert!(!bench.notes_of("prete", "flux_ouvert").is_empty());
    let statuses: Vec<VmComponentStatus> = state.components.iter().map(|c| c.status).collect();
    assert_eq!(
        statuses,
        vec![VmComponentStatus::Starts, VmComponentStatus::Starts]
    );
    bridge.stop().await;
}

// exigence: NSO-PYAPI-VM-06
#[tokio::test(flavor = "multi_thread")]
async fn protocol_version_different_denied() {
    let bench = Bench::new("version");
    let mut config = bench.config();
    config.failures_before_failed = 1;
    let bridge = start(config).await;
    let r = tokio::time::timeout(
        LIMIT,
        bridge.launch_vm(bench.definition("version", &["version=2"])),
    )
    .await
    .unwrap_or_else(|_| panic!("launch_vm blocked"));
    match r {
        Err(CompatError::ProtocolVersion {
            expected_value,
            received_entry,
        }) => {
            assert_eq!(expected_value, VERSION_PROTOCOL);
            assert_eq!(received_entry, 2);
        }
        other => panic!("ProtocolVersion expected: {other:?}"),
    }
    let pids = bench.pids("version");
    assert!(!pids.is_empty(), "the VM was launched");
    wait_dead(&pids, Duration::from_secs(10)).await;
    for b in bench.notes_of("version", "bonjour") {
        assert_eq!(b[0], "7", "CODE_ERREUR_VERSION_PROTOCOLE in BonjourReponse");
    }
    assert!(bench.notes_of("version", "flux_ouvert").is_empty());
    assert!(bench.notes_of("version", "point").is_empty());
    let r = create(
        &bridge,
        context("pt-version", "/v{1}", Vec::new(), Arc::new(Spy::default())),
    )
    .await;
    assert!(r.is_err(), "no data served by a refused VM: {r:?}");
    assert!(bench.notes_of("version", "create").is_empty());
    if let Some(e) = state_of(&bridge, "version") {
        assert_ne!(e.status, VmStatus::Ready);
    }
    bridge.stop().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn token_absent_or_false_refused() {
    let bench = Bench::new("jeton");
    let bridge = start(bench.config()).await;
    launch(&bridge, bench.definition("jeton-vm", &[])).await;
    wait_ready(&bridge, "jeton-vm").await;
    let address = bench.wait_notes("jeton-vm", "adresse", 1).await[0][0].clone();
    let is_true = bench.env_of("jeton-vm", "NOS_PONT_JETON")[0].clone();
    let bogus = "fa1e".repeat(16);
    let attempts = intruder(&bench, &address, "jeton-vm", &[&bogus]).await;
    let names: Vec<&str> = attempts.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "bonjour-sans",
            "lire-sans",
            "bonjour-0",
            "lire-0",
            "point-0"
        ]
    );
    for (attempt, code) in &attempts {
        assert_eq!(code, "UNAUTHENTICATED", "{attempt} must be refused");
    }
    assert!(
        !bridge
            .points_recorded()
            .iter()
            .any(|p| p.point == "pt-intrus"),
        "no data accepted from the intruder"
    );
    let start = Instant::now();
    loop {
        let j = log();
        let seen = j
            .lines()
            .any(|l| l.to_lowercase().contains("jeton") && l.contains("jeton-vm"));
        if seen {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the token refusal must be logged (named VM)"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let j = log();
    assert!(!j.contains(&bogus), "the presented token is never logged");
    assert!(!j.contains(&is_true), "the real token is never logged");
    let spy = Arc::new(Spy::default());
    let r = create(
        &bridge,
        context("pt-jeton-vm", "/j{1}", Vec::new(), spy.clone()),
    )
    .await;
    assert!(r.is_ok(), "the legitimate VM still serves: {r:?}");
    assert!(!spy.calls().iter().any(|a| a.contains("intrus")));
    bridge.stop().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn token_differs_each_launch() {
    let bench = Bench::new("jetons");
    let bridge = start(bench.config()).await;
    launch(&bridge, bench.definition("jetons", &[])).await;
    wait_ready(&bridge, "jetons").await;
    let spy = Arc::new(Spy::default());
    let r = create(
        &bridge,
        context("pt-jetons", "/m-kill/1", Vec::new(), spy.clone()),
    )
    .await;
    assert!(
        matches!(r, Err(ExternalCallbackError::VmDead { .. })),
        "{r:?}"
    );
    bench.wait_notes("jetons", "pid", 2).await;
    wait_ready(&bridge, "jetons").await;
    let r = create(
        &bridge,
        context("pt-jetons", "/m-exit3/2", Vec::new(), spy.clone()),
    )
    .await;
    assert!(
        matches!(r, Err(ExternalCallbackError::VmDead { .. })),
        "{r:?}"
    );
    bench.wait_notes("jetons", "pid", 3).await;
    wait_ready(&bridge, "jetons").await;
    let tokens = bench.env_of("jetons", "NOS_PONT_JETON");
    assert_eq!(tokens.len(), 3, "one token per launch");
    for j in &tokens {
        assert!(is_hex_64(j), "64-character hexadecimal token");
    }
    let unique_constraints: HashSet<&String> = tokens.iter().collect();
    assert_eq!(unique_constraints.len(), 3, "never the same token twice");
    let address = bench.notes_of("jetons", "adresse")[2][0].clone();
    let attempts = intruder(&bench, &address, "jetons", &[&tokens[0], &tokens[1]]).await;
    assert_eq!(attempts.len(), 8);
    for (attempt, code) in attempts.iter().filter(|(n, _)| !n.ends_with("-sans")) {
        assert_eq!(code, "UNAUTHENTICATED", "old token refused: {attempt}");
    }
    let r = create(
        &bridge,
        context("pt-jetons", "/ok/3", Vec::new(), spy.clone()),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    bridge.stop().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn socket_directory_permissions() {
    let bench = Bench::new("droits");
    let config = bench.config();
    let rep = config.directory_bridge();
    assert_eq!(rep, bench.root().join("etat").join("pont"));
    let me = fs::metadata("/proc/self")
        .unwrap_or_else(|e| panic!("/proc/self : {e}"))
        .uid();

    // Folder created as 0700, owned by the server.
    let bridge = start(config.clone()).await;
    let m = fs::symlink_metadata(&rep).unwrap_or_else(|e| panic!("bridge folder missing: {e}"));
    assert!(m.is_dir());
    assert_eq!(m.mode() & 0o777, 0o700, "bridge folder at 0700");
    assert_eq!(m.uid(), me, "bridge folder owned by the server");
    launch(&bridge, bench.definition("droits", &[])).await;
    wait_ready(&bridge, "droits").await;
    let address = PathBuf::from(&bench.wait_notes("droits", "adresse", 1).await[0][0]);
    assert!(
        address.starts_with(&rep),
        "socket in the bridge folder: {}",
        address.display()
    );
    let ms = fs::symlink_metadata(&address).unwrap_or_else(|e| panic!("socket missing: {e}"));
    assert!(ms.file_type().is_socket(), "socket Unix");
    assert_eq!(ms.uid(), me);
    bridge.stop().await;
    drop(bridge);

    // Wrong permissions: refused, nothing is corrected.
    let _ = fs::remove_dir_all(&rep);
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&rep)
        .unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&rep, fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
    match PythonBridge::start(config.clone()).await {
        Err(CompatError::InvalidBridgeDirectory { directory, reason }) => {
            assert_eq!(directory, rep);
            assert!(reason.contains("permissions"), "reason: {reason}");
        }
        other => panic!("PontRepertoireInvalide expected: {:?}", other.err()),
    }
    let m = fs::metadata(&rep).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(m.mode() & 0o777, 0o755, "no silent fix");

    // Symbolic link: refused.
    fs::remove_dir_all(&rep).unwrap_or_else(|e| panic!("{e}"));
    let elsewhere = bench.root().join("ailleurs");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&elsewhere)
        .unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&elsewhere, &rep).unwrap_or_else(|e| panic!("{e}"));
    match PythonBridge::start(config.clone()).await {
        Err(CompatError::InvalidBridgeDirectory { reason, .. }) => {
            assert!(reason.contains("symbolic link"), "reason: {reason}");
        }
        other => panic!("PontRepertoireInvalide expected: {:?}", other.err()),
    }

    // Something other than a folder: refused.
    fs::remove_file(&rep).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&rep, b"not a folder").unwrap_or_else(|e| panic!("{e}"));
    match PythonBridge::start(config.clone()).await {
        Err(CompatError::InvalidBridgeDirectory { reason, .. }) => {
            assert!(reason.contains("folder"), "reason: {reason}");
        }
        other => panic!("PontRepertoireInvalide expected: {:?}", other.err()),
    }

    // Stale socket from a previous run: deleted at startup.
    fs::remove_file(&rep).unwrap_or_else(|e| panic!("{e}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&rep)
        .unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&rep, fs::Permissions::from_mode(0o700)).unwrap_or_else(|e| panic!("{e}"));
    let stale = rep.join("vieux.sock");
    drop(
        std::os::unix::net::UnixListener::bind(&stale)
            .unwrap_or_else(|e| panic!("stale socket: {e}")),
    );
    assert!(stale.exists());
    let bridge = start(config).await;
    assert!(!stale.exists(), "stale socket removed by start");
    bridge.stop().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn no_tcp_port_open() {
    let bench = Bench::new("tcp");
    let prior: HashSet<u64> = inodes_tcp_listen()
        .intersection(&inodes_sockets("self"))
        .copied()
        .collect();
    let bridge = start(bench.config()).await;
    launch(&bridge, bench.definition("tcp-a", &[])).await;
    launch(&bridge, bench.definition("tcp-b", &[])).await;
    wait_ready(&bridge, "tcp-a").await;
    wait_ready(&bridge, "tcp-b").await;
    for vm in ["tcp-a", "tcp-b"] {
        let r = create(
            &bridge,
            context(
                &format!("pt-{vm}"),
                "/t{1}",
                Vec::new(),
                Arc::new(Spy::default()),
            ),
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
    }
    let listen = inodes_tcp_listen();
    let after: HashSet<u64> = listen
        .intersection(&inodes_sockets("self"))
        .copied()
        .collect();
    assert!(
        after.is_subset(&prior),
        "no new TCP port listening for the server: {:?}",
        after.difference(&prior).collect::<Vec<_>>()
    );
    for vm in ["tcp-a", "tcp-b"] {
        let pid = bench.pids(vm)[0].to_string();
        assert!(
            listen.intersection(&inodes_sockets(&pid)).next().is_none(),
            "no TCP port listening for the VM {vm}"
        );
        let address = PathBuf::from(&bench.notes_of(vm, "adresse")[0][0]);
        let m = fs::symlink_metadata(&address).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            m.file_type().is_socket(),
            "the bridge talks through a Unix socket"
        );
    }
    let unix = fs::read_to_string("/proc/net/unix").unwrap_or_default();
    assert!(
        unix.contains(&config_rep(&bench)),
        "Unix sockets of the bridge listening"
    );
    bridge.stop().await;
}

fn config_rep(bench: &Bench) -> String {
    bench.config().directory_bridge().display().to_string()
}

// exigence: NSO-PYAPI-CBCREATE-01, NSO-PYAPI-CBCREATE-02, NSO-SERVICE-MAPPING-07, NSO-SERVICE-MAPPING-12
#[tokio::test(flavor = "multi_thread")]
async fn create_with_writes_and_properties() {
    let bench = Bench::new("ecr");
    let bridge = start(bench.config()).await;
    launch(&bridge, bench.definition("ecr", &["create=ecritures"])).await;
    wait_ready(&bridge, "ecr").await;
    let spy = Arc::new(Spy::default());
    let entry = properties(&[
        ("a", "1"),
        ("b", "text with spaces"),
        ("vide", ""),
        ("unicode", "\u{e9}t\u{e9}=\u{2713}"),
    ]);
    let r = create(
        &bridge,
        context("pt-ecr", "/ex:svc{s1}", entry.clone(), spy.clone()),
    )
    .await
    .unwrap_or_else(|e| panic!("create : {e:?}"));
    assert_eq!(
        spy.writes(),
        vec![
            ("/ex:a{1}/b".to_owned(), "un".to_owned()),
            ("/ex:a{1}/c".to_owned(), "deux".to_owned()),
        ],
        "writes received in order"
    );
    assert_eq!(
        r.properties,
        properties(&[("cle-1", "valeur 1"), ("cle-2", "\u{e9}=2"), ("vide", "")]),
        "properties returned unchanged"
    );
    let create = bench.wait_notes("ecr", "create", 1).await[0].clone();
    assert_eq!(create[1], "pt-ecr", "point passed on");
    assert_eq!(create[2], "/ex:svc{s1}", "service path passed on");
    assert_ne!(create[3], "0", "transaction identifier is non-zero");
    let received_items: Vec<(String, String)> = create[6..]
        .chunks(2)
        .map(|c| (c[0].clone(), c.get(1).cloned().unwrap_or_default()))
        .collect();
    assert_eq!(received_items, entry, "input proplist unchanged");
    assert_eq!(
        bench.notes_of("ecr", "ecritures"),
        vec![vec!["0".to_owned(), "0".to_owned()]]
    );
    bridge.stop().await;
}

// exigence: NSO-PYAPI-CBCREATE-01
#[tokio::test(flavor = "multi_thread")]
async fn calls_vm_during_create() {
    let bench = Bench::new("appels");
    let bridge = start(bench.config()).await;
    launch(&bridge, bench.definition("appels", &["create=appels"])).await;
    wait_ready(&bridge, "appels").await;
    let spy = Arc::new(Spy::default());
    let r = create(
        &bridge,
        context("pt-appels", "/ex:svc{a}", Vec::new(), spy.clone()),
    )
    .await
    .unwrap_or_else(|e| panic!("create : {e:?}"));
    assert_eq!(r.properties, properties(&[("fini", "oui")]));
    let one = |key: &str| {
        bench
            .notes_of("appels", key)
            .first()
            .cloned()
            .unwrap_or_default()
    };
    assert_eq!(one("session")[0], "0", "OuvrirSession");
    assert_ne!(one("session")[1], "0", "session identifier");
    assert_eq!(one("attache")[0], "0", "OpenTransaction attached");
    assert_ne!(one("attache")[1], "0");
    assert_eq!(one("lire"), vec!["0", "True", "v-lu"], "Lire");
    assert_eq!(one("ecrire"), vec!["0"], "Ecrire");
    assert_eq!(one("existe"), vec!["0", "True"], "Existe");
    assert_eq!(one("cles"), vec!["0", "False", "a", "b"], "ListerCles");
    assert_eq!(
        one("schema"),
        vec!["0", "liste", "2", "nom"],
        "Schema (liste)"
    );
    assert_eq!(one("template"), vec!["0"], "AppliquerTemplate");
    assert_eq!(one("journal"), vec!["0"], "Journal");
    assert_eq!(one("fermer_tx"), vec!["0"], "FermerTransaction");
    assert_ne!(one("tx_faux")[0], "0", "invented transaction: error");
    let completed = bench.wait_notes("appels", "tx_finie", 1).await[0].clone();
    assert_ne!(completed[0], "0", "transaction of a finished create: error");
    assert_eq!(
        spy.calls(),
        vec![
            "lire /ex:l".to_owned(),
            "ecrire /ex:w=9".to_owned(),
            "existe /ex:e".to_owned(),
            "lister /ex:liste".to_owned(),
            "schema /ex:liste".to_owned(),
            "template tpl-1".to_owned(),
        ],
        "each call relayed to the transaction of the create, nothing else"
    );
    let templates = spy.templates.lock().map(|t| t.clone()).unwrap_or_default();
    assert_eq!(templates.len(), 1);
    assert_eq!(templates[0].name, "tpl-1");
    assert_eq!(templates[0].variables, properties(&[("V", "'x'")]));
    assert_eq!(templates[0].flags, 3);
    bridge.stop().await;
}

// exigence: NSO-PYAPI-VM-05, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn fifty_create_in_parallel() {
    let bench = Bench::new("cinquante");
    let mut config = bench.config();
    config.max_simultaneous_callbacks = 8;
    let bridge = start(config).await;
    launch(
        &bridge,
        bench.definition("cinquante", &["create=paralleles"]),
    )
    .await;
    wait_ready(&bridge, "cinquante").await;
    let callback = bridge.callback_for("pt-cinquante");
    let mut tasks = Vec::new();
    for i in 0..50u32 {
        let callback = callback.clone();
        let spy = Arc::new(Spy::default());
        let path = format!("/ex:svc{{{i}}}");
        let ctx = context(
            "pt-cinquante",
            &path,
            properties(&[("i", &i.to_string())]),
            spy.clone(),
        );
        tasks.push((
            i,
            path,
            spy,
            tokio::spawn(async move { callback.create(ctx).await }),
        ));
    }
    for (i, path, spy, task) in tasks {
        let r = match tokio::time::timeout(LIMIT, task).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => panic!("task {i}: {e}"),
            Err(_) => panic!("create {i} blocked"),
        };
        let r = r.unwrap_or_else(|e| panic!("create {i} : {e:?}"));
        assert_eq!(
            r.properties,
            properties(&[("i", &i.to_string()), ("chemin", &path), ("ecrire", "0")]),
            "reply attached to its request"
        );
        assert_eq!(
            spy.writes(),
            vec![("/r".to_owned(), path.clone())],
            "write attached to the right transaction"
        );
    }
    let max = bench
        .notes_of("cinquante", "en_vol")
        .iter()
        .filter_map(|n| n[0].parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    assert!(max <= 8, "never more than 8 callbacks in flight: {max}");
    assert!(
        max >= 2,
        "callbacks processed in parallel (threading): {max}"
    );
    assert_eq!(bench.notes_of("cinquante", "create").len(), 50);
    bridge.stop().await;
}

// exigence: BRIEF-SIG-4
#[tokio::test(flavor = "multi_thread")]
async fn traceparent_propagated() {
    let bench = Bench::new("trace");
    let bridge = start(bench.config()).await;
    launch(&bridge, bench.definition("trace", &[])).await;
    wait_ready(&bridge, "trace").await;
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let mut ctx = context("pt-trace", "/t{1}", Vec::new(), Arc::new(Spy::default()));
    ctx.traceparent = Some(tp.to_owned());
    assert!(create(&bridge, ctx).await.is_ok());
    for i in 2..4 {
        let ctx = context(
            "pt-trace",
            &format!("/t{{{i}}}"),
            Vec::new(),
            Arc::new(Spy::default()),
        );
        assert!(create(&bridge, ctx).await.is_ok());
    }
    let creates = bench.wait_notes("trace", "create", 3).await;
    let received_list: Vec<Option<String>> = creates.iter().map(|c| trace_id(&c[4])).collect();
    assert_eq!(
        received_list[0].as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736"),
        "same trace identifier passed to the VM: {:?}",
        creates[0]
    );
    let t2 = received_list[1]
        .clone()
        .unwrap_or_else(|| panic!("traceparent created by the server: {:?}", creates[1]));
    let t3 = received_list[2]
        .clone()
        .unwrap_or_else(|| panic!("traceparent created by the server: {:?}", creates[2]));
    assert_ne!(t2, "0".repeat(32));
    assert_ne!(t2, t3, "a new trace per create without traceparent");
    bridge.stop().await;
}

// exigence: NSO-PYAPI-DELAI-04
#[tokio::test(flavor = "multi_thread")]
async fn stop_vm_timeout_configurable() {
    let bench = Bench::new("arret");
    let mut config = bench.config();
    config.stop_timeout = Duration::from_secs(2);
    let bridge = start(config).await;
    let own = launch(&bridge, bench.definition("arret-propre", &["arret_ms=300"])).await;
    let stubborn = launch(&bridge, bench.definition("arret-tetue", &["arret=ignorer"])).await;
    wait_ready(&bridge, "arret-propre").await;
    wait_ready(&bridge, "arret-tetue").await;
    let addresses: Vec<PathBuf> = ["arret-propre", "arret-tetue"]
        .iter()
        .map(|vm| PathBuf::from(&bench.notes_of(vm, "adresse")[0][0]))
        .collect();

    let start = Instant::now();
    tokio::time::timeout(LIMIT, bridge.stop_vm(&own))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm blocked"))
        .unwrap_or_else(|e| panic!("arreter_vm : {e:?}"));
    let duration = start.elapsed();
    assert!(
        duration < Duration::from_millis(1800),
        "the VM that finishes in 300 ms does not wait for the whole delay: {duration:?}"
    );
    let stopping = bench.notes_of("arret-propre", "arret");
    assert_eq!(stopping.len(), 1, "arreter sent on the stream");
    assert_eq!(stopping[0][1], "2000", "stop delay passed on");
    assert_eq!(
        bench.notes_of("arret-propre", "fin_propre").len(),
        1,
        "clean end"
    );

    let start = Instant::now();
    tokio::time::timeout(LIMIT, bridge.stop_vm(&stubborn))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm blocked"))
        .unwrap_or_else(|e| panic!("arreter_vm : {e:?}"));
    let duration = start.elapsed();
    assert!(
        duration >= Duration::from_millis(1800),
        "the VM that ignores arreter has its delay: {duration:?}"
    );
    assert!(
        duration < Duration::from_secs(8),
        "then it is killed: {duration:?}"
    );
    let pids: Vec<u32> = ["arret-propre", "arret-tetue"]
        .iter()
        .flat_map(|vm| bench.pids(vm))
        .collect();
    wait_dead(&pids, Duration::from_secs(5)).await;
    for a in &addresses {
        assert!(!a.exists(), "socket removed: {}", a.display());
    }
    for vm in ["arret-propre", "arret-tetue"] {
        assert_eq!(
            state_of(&bridge, vm).map(|e| e.status),
            Some(VmStatus::WasHalted)
        );
    }
    assert!(matches!(
        bridge.stop_vm(&IdVm::new("inconnue")).await,
        Err(CompatError::VmUnknown { .. })
    ));
    bridge.stop().await;
}

// exigence: NSO-PYAPI-DELAI-04
#[tokio::test(flavor = "multi_thread")]
async fn stop_timeout_default_one_second() {
    let bench = Bench::new("defaut");
    let default_value = ConfigBridge::default();
    assert_eq!(default_value.stop_timeout, Duration::from_secs(1));
    let config = ConfigBridge {
        state_directory: bench.root().join("etat"),
        python_bridge_paths: env_python().paths.clone(),
        ..ConfigBridge::default()
    };
    let bridge = start(config).await;
    let id = launch(&bridge, bench.definition("defaut", &["arret=ignorer"])).await;
    wait_ready(&bridge, "defaut").await;
    let start = Instant::now();
    tokio::time::timeout(LIMIT, bridge.stop_vm(&id))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm blocked"))
        .unwrap_or_else(|e| panic!("arreter_vm : {e:?}"));
    let duration = start.elapsed();
    assert!(
        duration >= Duration::from_millis(800) && duration < Duration::from_secs(5),
        "default stop delay of one second: {duration:?}"
    );
    assert_eq!(bench.notes_of("defaut", "arret")[0][1], "1000");
    wait_dead(&bench.pids("defaut"), Duration::from_secs(5)).await;
    bridge.stop().await;
}

// exigence: NSO-PYAPI-LOG-05
#[tokio::test(flavor = "multi_thread")]
async fn log_of_vm_bounded() {
    let bench = Bench::new("journal");
    let mut config = bench.config();
    config.max_log_line_size = 100;
    config.max_log_throughput = 20;
    let bridge = start(config).await;
    launch(&bridge, bench.definition("vmjournal", &["sortie=journal"])).await;
    wait_ready(&bridge, "vmjournal").await;
    bench.wait_notes("vmjournal", "journal_fini", 1).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let token = bench.env_of("vmjournal", "NOS_PONT_JETON")[0].clone();
    let j = log();
    let line = |pattern: &str| -> String {
        j.lines()
            .find(|l| l.contains(pattern))
            .unwrap_or_else(|| panic!("line « {pattern} » absent from the server log"))
            .to_owned()
    };
    assert!(
        line("STDOUT-COURTE-MARQUE").contains("vm:vmjournal:stdout"),
        "stdout line attached to the VM"
    );
    let long = line("STDERR-LONGUE-");
    assert!(long.contains("vm:vmjournal:stderr"));
    assert!(
        !j.contains(&"x".repeat(101)),
        "stderr line truncated to 100 bytes"
    );
    let rpc = line("JOURNAL-RPC-MARQUE");
    assert!(
        rpc.contains("vmjournal") && rpc.contains("paquet-journal"),
        "Journal line attached to the VM and the package: {rpc}"
    );
    assert!(
        !j.contains(&"y".repeat(101)),
        "Journal truncated to 100 bytes"
    );
    let ctl = line("CTL-");
    assert!(
        !ctl.contains('\u{1b}') && !ctl.contains('\0') && !ctl.contains('\r'),
        "control characters replaced: {ctl:?}"
    );
    let displayed = line("JETON-AFFICHE=");
    assert!(displayed.contains("***"), "token masked: {displayed}");
    assert!(!j.contains(&token), "the token is never logged");
    let burst = j.lines().filter(|l| l.contains("RAFALE-")).count();
    assert!(burst >= 1, "part of the burst is logged");
    assert!(
        burst <= 200,
        "rate bounded (20 lines per second): {burst} lines out of 2000"
    );
    bridge.stop().await;
}

// exigence: NSO-PYAPI-VM-03, NSO-PYAPI-VM-06
#[tokio::test(flavor = "multi_thread")]
async fn two_vm_independent() {
    let bench = Bench::new("deux");
    let bridge = start(bench.config()).await;
    let a = launch(&bridge, bench.definition("deux-a", &[])).await;
    launch(&bridge, bench.definition("deux-b", &[])).await;
    wait_ready(&bridge, "deux-a").await;
    wait_ready(&bridge, "deux-b").await;
    let address_a = bench.notes_of("deux-a", "adresse")[0][0].clone();
    let address_b = bench.notes_of("deux-b", "adresse")[0][0].clone();
    assert_ne!(address_a, address_b, "one socket per VM");
    assert_ne!(
        bench.env_of("deux-a", "NOS_PONT_JETON"),
        bench.env_of("deux-b", "NOS_PONT_JETON"),
        "one token per VM"
    );
    for vm in ["deux-a", "deux-b"] {
        let r = create(
            &bridge,
            context(
                &format!("pt-{vm}"),
                "/d{1}",
                Vec::new(),
                Arc::new(Spy::default()),
            ),
        )
        .await
        .unwrap_or_else(|e| panic!("{vm} : {e:?}"));
        assert!(r.properties.contains(&("vm".to_owned(), vm.to_owned())));
    }
    let pid_a = bench.pids("deux-a")[0];
    let pid_b = bench.pids("deux-b")[0];
    tokio::time::timeout(LIMIT, bridge.stop_vm(&a))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm blocked"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    wait_dead(&[pid_a], Duration::from_secs(5)).await;
    assert!(alive(pid_b), "stopping A does not touch B");
    assert_eq!(
        state_of(&bridge, "deux-b").map(|e| e.status),
        Some(VmStatus::Ready)
    );
    let r = create(
        &bridge,
        context("pt-deux-b", "/d{2}", Vec::new(), Arc::new(Spy::default())),
    )
    .await;
    assert!(r.is_ok(), "B still serves: {r:?}");
    assert_eq!(bench.pids("deux-b").len(), 1, "B never relaunched");
    bridge.stop().await;
}

// exigence: BRIEF-SEC-1, BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread")]
async fn environment_of_vm() {
    let bench = Bench::new("env");
    let config = bench.config();
    let rep = config.directory_bridge();
    let bridge = start(config).await;
    let folder_package = bench.root().join("paquet-python");
    fs::create_dir_all(&folder_package).unwrap_or_else(|e| panic!("{e}"));
    let mut def = bench.definition("envvm", &[]);
    def.python_path = vec![folder_package.clone()];
    launch(&bridge, def).await;
    wait_ready(&bridge, "envvm").await;
    let keys = bench.notes_of("envvm", "env")[0].clone();
    assert_eq!(
        keys,
        vec![
            "LANG",
            "NOS_PONT_ADRESSE",
            "NOS_PONT_JETON",
            "NOS_VM_NOM",
            "PATH",
            "PYTHONPATH"
        ],
        "exactly six variables"
    );
    assert_eq!(
        bench.env_of("envvm", "NOS_VM_NOM"),
        vec!["envvm".to_owned()]
    );
    assert!(!bench.env_of("envvm", "LANG")[0].is_empty());
    let mut expected: Vec<String> = env_python()
        .paths
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    expected.push(folder_package.display().to_string());
    let pythonpath: Vec<String> = bench.env_of("envvm", "PYTHONPATH")[0]
        .split(':')
        .map(str::to_owned)
        .collect();
    assert_eq!(
        pythonpath, expected,
        "bridge paths first, then those of the package"
    );
    let path = bench.env_of("envvm", "PATH")[0].clone();
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        assert!(!path.contains(&home), "minimal PATH, without HOME: {path}");
    }
    assert!(!path.contains(".cargo"), "PATH minimal : {path}");
    let cwd = PathBuf::from(&bench.notes_of("envvm", "cwd")[0][0]);
    assert!(
        cwd.starts_with(&rep),
        "current folder in the bridge folder: {}",
        cwd.display()
    );

    let mut two_points = bench.definition("envdeuxpoints", &[]);
    two_points.python_path = vec![PathBuf::from("/tmp/a:b")];
    assert!(matches!(
        bridge.launch_vm(two_points).await,
        Err(CompatError::VmStartup { .. })
    ));
    let mut relative = bench.definition("envrelatif", &[]);
    relative.python_path = vec![PathBuf::from("relatif/python")];
    assert!(matches!(
        bridge.launch_vm(relative).await,
        Err(CompatError::VmStartup { .. })
    ));
    assert!(bench.pids("envdeuxpoints").is_empty() && bench.pids("envrelatif").is_empty());
    bridge.stop().await;
}

// exigence: NSO-PYAPI-DELAI-01
#[tokio::test(flavor = "multi_thread")]
async fn request_and_new_session_timeouts() {
    let bench = Bench::new("delais");
    let mut config = bench.config();
    config.new_session_timeout = Duration::from_millis(500);
    config.request_timeout = Duration::from_millis(900);
    let bridge = start(config).await;
    launch(&bridge, bench.definition("delais", &["session=1"])).await;
    wait_ready(&bridge, "delais").await;
    let hello = bench.notes_of("delais", "bonjour")[0].clone();
    assert_eq!(hello[1], "500", "new-session delay distinct");
    assert_eq!(hello[2], "900", "request delay distinct");
    let session = bench.notes_of("delais", "session")[0].clone();
    assert_eq!(session[0], "0", "OuvrirSession within its delay");
    assert_ne!(session[1], "0");

    let spy = Arc::new(Spy {
        slowness_read: Some(Duration::from_secs(10)),
        ..Spy::default()
    });
    let start = Instant::now();
    let r = create(
        &bridge,
        context("pt-delais", "/m-lire_lent/1", Vec::new(), spy.clone()),
    )
    .await;
    let duration = start.elapsed();
    match r {
        Err(ExternalCallbackError::TimeoutExceeded { timeout_ms }) => assert_eq!(timeout_ms, 900),
        other => panic!("DelaiDepasse expected: {other:?}"),
    }
    assert!(
        duration >= Duration::from_millis(800) && duration < Duration::from_secs(6),
        "request delay applied: {duration:?}"
    );
    let abandon = spy
        .read_abandoned
        .lock()
        .map(|g| *g)
        .unwrap_or_else(|_| panic!("lock"));
    match abandon {
        Some(t) => assert!(
            t.duration_since(start) < Duration::from_secs(6),
            "slow Lire abandoned at its delay"
        ),
        None => panic!("the slow Lire was not abandoned"),
    }
    let error = state_of(&bridge, "delais")
        .and_then(|e| e.last_error)
        .unwrap_or_else(|| panic!("last error expected"));
    assert!(error.class_name.contains("DelaiDepasse"), "{error:?}");
    assert!(
        error.message.contains("request"),
        "call named « requete »: {error:?}"
    );
    assert!(bridge.counters().exceeded_timeouts >= 1);
    bridge.stop().await;
}

// exigence: NSO-PYAPI-VM-08, BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread")]
async fn vms_state_exposes_fields() {
    let bench = Bench::new("etat");
    let mut config = bench.config();
    config.failures_before_failed = 3;
    let bridge = start(config).await;
    let mut def = bench.definition_packages(
        "e-prete",
        &["pa", "pb"],
        &["composants=pa:c1:pa.main.C1:ok"],
    );
    def.components = vec![component("pa", "c1", "pa.main.C1")];
    launch(&bridge, def).await;
    let stopped = launch(&bridge, bench.definition("e-arretee", &[])).await;
    match tokio::time::timeout(
        LIMIT,
        bridge.launch_vm(bench.definition("e-echec", &["apres_bonjour=crash"])),
    )
    .await
    {
        Ok(Ok(_)) | Ok(Err(CompatError::VmStartup { .. })) => {}
        other => panic!("launch of e-echec: {other:?}"),
    }
    wait_ready(&bridge, "e-prete").await;
    wait_ready(&bridge, "e-arretee").await;
    tokio::time::timeout(LIMIT, bridge.stop_vm(&stopped))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm blocked"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    wait_status(
        &bridge,
        "e-echec",
        VmStatus::InFailure,
        Duration::from_secs(20),
    )
    .await;

    let states = bridge.vms_state();
    let names: Vec<&str> = states.iter().map(|e| e.id.name()).collect();
    assert_eq!(
        names,
        vec!["e-arretee", "e-echec", "e-prete"],
        "sorted by name"
    );
    let ready_flag = &states[2];
    assert_eq!(ready_flag.status, VmStatus::Ready);
    assert_eq!(ready_flag.packages, vec!["pa".to_owned(), "pb".to_owned()]);
    assert_eq!(ready_flag.relaunches, 0);
    assert!(ready_flag.last_error.is_none());
    assert_eq!(ready_flag.components.len(), 1);
    assert_eq!(ready_flag.components[0].package, "pa");
    assert_eq!(ready_flag.components[0].component, "c1");
    assert_eq!(ready_flag.components[0].class_name, "pa.main.C1");
    assert_eq!(ready_flag.components[0].status, VmComponentStatus::Starts);
    assert!(ready_flag.components[0].error.is_none());
    assert_eq!(states[0].status, VmStatus::WasHalted);
    let failure = &states[1];
    assert_eq!(failure.status, VmStatus::InFailure);
    assert!(failure.relaunches >= 1, "relaunches counted: {failure:?}");
    let error = failure
        .last_error
        .clone()
        .unwrap_or_else(|| panic!("last error of the failed VM"));
    assert!(!error.class_name.is_empty());

    let text = format!("{states:?}");
    for vm in ["e-prete", "e-arretee", "e-echec"] {
        for token in bench.env_of(vm, "NOS_PONT_JETON") {
            assert!(!text.contains(&token), "never the token in the state");
        }
        for address in bench.notes_of(vm, "adresse") {
            assert!(
                !text.contains(&address[0]),
                "never the address in the state"
            );
        }
    }
    bridge.stop().await;
}

// exigence: NSO-PYAPI-VM-05
#[tokio::test(flavor = "multi_thread")]
async fn multiprocessing_handled_as_threading() {
    let bench = Bench::new("multi");
    let bridge = start(bench.config()).await;
    let mut def = bench.definition("vmmulti", &[]);
    def.callback_model = CallbackModel::Multiprocessing;
    launch(&bridge, def).await;
    wait_ready(&bridge, "vmmulti").await;
    let hello = bench.notes_of("vmmulti", "bonjour")[0].clone();
    assert_eq!(hello[5], "1", "requested model: MULTIPROCESSING");
    assert_eq!(hello[6], "0", "effective model: THREADING");
    let r = create(
        &bridge,
        context("pt-vmmulti", "/mp{1}", Vec::new(), Arc::new(Spy::default())),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(bench.pids("vmmulti").len(), 1, "a single process");
    let j = log();
    assert!(
        j.lines().any(|l| l.contains("WARN")
            && l.to_lowercase().contains("multiprocessing")
            && (l.contains("vmmulti") || l.contains("paquet-vmmulti"))),
        "warning in the server log"
    );
    bridge.stop().await;
}

// exigence: NSO-PYAPI-VM-04, NSO-PYAPI-VM-07
#[tokio::test(flavor = "multi_thread")]
async fn recording_of_points_and_component_state() {
    let bench = Bench::new("points");
    let bridge = start(bench.config()).await;
    let mut def = bench.definition_packages(
        "pts",
        &["pa"],
        &[
            "points=pt-a:pa.main.A:1:0;pt-b:pa.main.B:0:1",
            "composants=pa:c1:pa.main.C1:ok;pa:c2:pa.main.C2:echec",
        ],
    );
    def.components = vec![
        component("pa", "c1", "pa.main.C1"),
        component("pa", "c2", "pa.main.C2"),
    ];
    launch(&bridge, def).await;
    wait_ready(&bridge, "pts").await;
    launch(
        &bridge,
        bench.definition_packages(
            "pts-autre",
            &["pb"],
            &["points=pt-a:pb.main.X:0:0;pt-c:pb.main.C:0:0"],
        ),
    )
    .await;
    wait_ready(&bridge, "pts-autre").await;
    let points_other = bench.notes_of("pts-autre", "point");
    assert_eq!(points_other.len(), 2);
    assert_ne!(
        points_other[0][1], "0",
        "pt-a already taken by another VM: refused"
    );
    assert_eq!(points_other[1][1], "0", "pt-c accepted");

    let points = bridge.points_recorded();
    let names: Vec<&str> = points.iter().map(|p| p.point.as_str()).collect();
    assert_eq!(names, vec!["pt-a", "pt-b", "pt-c"], "sorted by point");
    assert_eq!(points[0].vm, IdVm::new("pts"));
    assert_eq!(points[0].class_name, "pa.main.A");
    assert!(points[0].pre_modification && !points[0].post_modification);
    assert_eq!(points[1].vm, IdVm::new("pts"));
    assert!(!points[1].pre_modification && points[1].post_modification);
    assert_eq!(points[2].vm, IdVm::new("pts-autre"));
    assert_eq!(
        bridge.callback_for("pt-a").capabilities(),
        CallbackCapabilities {
            pre_modification: true,
            post_modification: false
        }
    );
    assert_eq!(
        bridge.callback_for("pt-b").capabilities(),
        CallbackCapabilities {
            pre_modification: false,
            post_modification: true
        }
    );
    for point in ["pt-a", "pt-b"] {
        let r = create(
            &bridge,
            context(point, "/p{1}", Vec::new(), Arc::new(Spy::default())),
        )
        .await;
        assert!(r.is_ok(), "{point} : {r:?}");
    }
    let served: Vec<String> = bench
        .notes_of("pts", "create")
        .iter()
        .map(|c| c[1].clone())
        .collect();
    assert_eq!(served, vec!["pt-a".to_owned(), "pt-b".to_owned()]);
    assert!(bench.notes_of("pts-autre", "create").is_empty());

    let state = state_of(&bridge, "pts").unwrap_or_else(|| panic!("VM pts missing"));
    assert_eq!(state.components.len(), 2);
    assert_eq!(state.components[0].component, "c1");
    assert_eq!(state.components[0].status, VmComponentStatus::Starts);
    assert!(state.components[0].error.is_none());
    assert_eq!(state.components[1].component, "c2");
    assert_eq!(state.components[1].status, VmComponentStatus::InFailure);
    let error = state.components[1]
        .error
        .clone()
        .unwrap_or_else(|| panic!("error of the failed component"));
    assert_eq!(error.class_name, "RuntimeError");
    assert_eq!(error.message, "setup a echoue");
    assert!(error.trace.starts_with("Traceback") && error.trace.contains('\n'));
    bridge.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cdb_subscription_is_recorded_and_matching_committed_changes_are_delivered() {
    let bench = Bench::new("cdb");
    let bridge = start(bench.config()).await;
    let vm = launch(
        &bridge,
        bench.definition_packages(
            "cdb-vm",
            &["pa"],
            &["cdb=/m:root|pa.main.Subscriber|7|0;/m:oper|pa.main.OperSubscriber|9|1"],
        ),
    )
    .await;
    wait_ready(&bridge, vm.name()).await;

    let subscriptions = bridge.cdb_subscribers_recorded();
    assert_eq!(subscriptions.len(), 2);
    assert_eq!(subscriptions[0].keypath, "/m:root");
    assert_eq!(subscriptions[0].vm, vm);
    assert_eq!(subscriptions[0].priority, 7);
    assert!(!subscriptions[0].operational);
    assert_eq!(subscriptions[1].keypath, "/m:oper");
    assert_eq!(subscriptions[1].priority, 9);
    assert!(subscriptions[1].operational);

    bridge
        .notify_cdb_changes(
            vec![CdbChange {
                keypath: "/m:root/leaf".into(),
                operation: 4,
                old_value: Some("before".into()),
                new_value: Some("after".into()),
            }],
            false,
        )
        .await;
    let changes = bench.wait_notes(vm.name(), "cdb_change", 1).await;
    assert_eq!(changes[0], ["/m:root/leaf", "4", "before", "after"]);

    bridge
        .notify_cdb_changes(
            vec![CdbChange {
                keypath: "/m:oper/leaf".into(),
                operation: 4,
                old_value: None,
                new_value: Some("oper".into()),
            }],
            true,
        )
        .await;
    let changes = bench.wait_notes(vm.name(), "cdb_change", 2).await;
    assert_eq!(changes[1], ["/m:oper/leaf", "4", "", "oper"]);
    bridge.stop().await;
}

// exigence: NSO-SERVICE-MAPPING-07
#[tokio::test(flavor = "multi_thread")]
async fn callback_for_unknown_point() {
    let bench = Bench::new("inconnu");
    let bridge = start(bench.config()).await;
    launch(&bridge, bench.definition("inconnu", &[])).await;
    wait_ready(&bridge, "inconnu").await;
    let callback = bridge.callback_for("absent");
    assert_eq!(callback.capabilities(), CallbackCapabilities::default());
    let r = tokio::time::timeout(
        LIMIT,
        callback.create(context(
            "absent",
            "/x{1}",
            Vec::new(),
            Arc::new(Spy::default()),
        )),
    )
    .await
    .unwrap_or_else(|_| panic!("create blocked"));
    assert!(
        matches!(r, Err(ExternalCallbackError::Absent)),
        "RappelAbsent : {r:?}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        bench.notes_of("inconnu", "create").is_empty(),
        "nothing is sent to a VM"
    );
    bridge.stop().await;
}

// A VM stopped on purpose can be launched again under the same name (this is how a package reload
// replaces a modified VM); a VM that is still running cannot.
#[tokio::test(flavor = "multi_thread")]
async fn stopped_vm_can_be_launched_again_but_running_one_cannot() {
    let bench = Bench::new("relance");
    let mut config = bench.config();
    config.stop_timeout = Duration::from_secs(2);
    let bridge = start(config).await;
    let id = launch(&bridge, bench.definition("relance", &[])).await;
    wait_ready(&bridge, "relance").await;
    let again = bridge.launch_vm(bench.definition("relance", &[])).await;
    assert!(
        matches!(again, Err(CompatError::VmAlreadyLaunched { .. })),
        "{again:?}"
    );
    tokio::time::timeout(LIMIT, bridge.stop_vm(&id))
        .await
        .unwrap_or_else(|_| panic!("stop_vm blocked"))
        .unwrap_or_else(|e| panic!("stop_vm: {e:?}"));
    let relaunched = launch(&bridge, bench.definition("relance", &[])).await;
    assert_eq!(relaunched.name(), "relance");
    wait_ready(&bridge, "relance").await;
}
