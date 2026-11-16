//! Tests verrouillés de WP612T : pont gRPC entre le serveur et une VM Python, échanges normaux.
//!
//! Contrat : proposition WP601 § 6 (`agentwork/proposals/contrats/WP601-contrat-j6-compat.md`) et
//! `crates/nos-compat/proto/python_bridge.proto`. Les VM de test sont de petits scripts Python écrits par ces
//! tests dans un dossier temporaire ; ils n'utilisent que les talons gRPC `ncs._proto` (WP602) et sont lancés
//! par `DefinitionVm::command`. Les tests exigent `python3` avec `grpcio` et `protobuf` : s'ils manquent, le
//! test échoue avec un message explicite.
//!
//! Observation : chaque VM écrit des « notes » (une ligne `clusteré<TAB>value...` par événement) dans un fichier
//! du dossier temporaire ; le journal du serveur est capturé par un abonné `tracing` global ; les appels de
//! la VM vers la transaction arrivent dans un espion qui implémente `ServiceTransactionAccess`.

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
    PythonComponent, ConfigBridge, DefinitionVm, VmState, IdVm, PythonBridge, VmComponentStatus,
    VmStatus, VERSION_PROTOCOL,
};
use nos_services::errors::ServiceError;
use nos_services::servicepoint::{
    ServiceTransactionAccess, CallbackCapabilities, CallbackContext, NodeDescription,
    ExternalCallbackError, FutureCallback, NodeKind, KeyBatch, TemplateParameters, Properties,
    CallbackResult,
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

/// Processus intrus : appelle la socket d'une VM sans jeton, puis avec les jetons donnés. Écrit
/// `attempt<TAB>code` sur sa sortie standard.
const INTRUDER_SCRIPT: &str = r##"# Intrus de WP612T, ecrit par les tests (jamais livre).
import sys
import grpc
from ncs._proto import pont_python_pb2 as pb
from ncs._proto import pont_python_pb2_grpc as pbg

adresse = sys.argv[1]
vm = sys.argv[2]
jetons = sys.argv[3:]
cible = adresse if adresse.startswith("unix:") else "unix:" + adresse
stub = pbg.ServeurStub(
    grpc.insecure_channel(cible, options=[("grpc.default_authority", "localhost")])
)


def essai(nom, f):
    try:
        f()
        print(nom + "\tOK", flush=True)
    except grpc.RpcError as e:
        print(nom + "\t" + e.code().name, flush=True)


essai("bonjour-sans", lambda: stub.Bonjour(pb.BonjourDemande(version_protocole=1, vm=vm), timeout=10))
essai("lire-sans", lambda: stub.Lire(pb.LireDemande(contexte=pb.Contexte(vm=vm), chemin="/ex:intrus"), timeout=10))
for i, j in enumerate(jetons):
    m = (("nos-jeton", j),)
    essai("bonjour-%d" % i, lambda m=m: stub.Bonjour(pb.BonjourDemande(version_protocole=1, vm=vm), metadata=m, timeout=10))
    essai("lire-%d" % i, lambda m=m: stub.Lire(pb.LireDemande(contexte=pb.Contexte(vm=vm), chemin="/ex:intrus"), metadata=m, timeout=10))
    essai("point-%d" % i, lambda m=m: stub.EnregistrerPoint(pb.EnregistrerPointDemande(contexte=pb.Contexte(vm=vm), point="pt-intrus", classe="x.Y"), metadata=m, timeout=10))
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
    intruder: PathBuf,
}

impl Bench {
    fn new(label: &str) -> Bench {
        let _ = env_python();
        let _ = capture();
        let folder = Folder::new(label);
        let script = folder.0.join("vm_test.py");
        let intruder = folder.0.join("intrus.py");
        fs::write(&script, SCRIPT_VM).unwrap_or_else(|e| panic!("écriture du script : {e}"));
        fs::write(&intruder, INTRUDER_SCRIPT).unwrap_or_else(|e| panic!("écriture de l'intrus : {e}"));
        fs::create_dir_all(folder.0.join("etat"))
            .unwrap_or_else(|e| panic!("dossier d'état : {e}"));
        Bench {
            folder,
            script,
            intruder,
        }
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

    /// Valeur d'environnement vue par chaque lancement de la VM.
    fn env_of(&self, vm: &str, key: &str) -> Vec<String> {
        self.notes_of(vm, "envval")
            .into_iter()
            .filter(|n| n.first().map(String::as_str) == Some(key))
            .map(|n| n.get(1).cloned().unwrap_or_default())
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

    fn calls(&self) -> Vec<String> {
        self.calls.lock().map(|a| a.clone()).unwrap_or_default()
    }

    fn writes(&self) -> Vec<(String, String)> {
        self.writes.lock().map(|a| a.clone()).unwrap_or_default()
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

/// Lance l'intrus (autre processus) contre une socket ; rend (essai, code gRPC).
async fn intruder(bench: &Bench, address: &str, vm: &str, tokens: &[&str]) -> Vec<(String, String)> {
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
        Ok(Err(e)) => panic!("lancement de l'intrus : {e}"),
        Err(_) => panic!("intrus bloqué plus de 30 s"),
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .collect()
}

/// Identifiant de trace (32 hexadécimaux) d'un `traceparent` W3C bien formé.
fn trace_id(tp: &str) -> Option<String> {
    let p: Vec<&str> = tp.split('-').collect();
    let hex_text = |s: &str, n: usize| s.len() == n && s.chars().all(|c| c.is_ascii_hexdigit());
    if p.len() == 4 && hex_text(p[0], 2) && hex_text(p[1], 32) && hex_text(p[2], 16) && hex_text(p[3], 2) {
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
    assert_eq!(hello[0], "0", "Bonjour accepté : {hello:?}");
    assert_eq!(hello[2], "21000", "delai_requete_ms transmis");
    assert_eq!(hello[3], "1500", "delai_arret_ms transmis");
    assert_eq!(hello[4], "8", "rappels_simultanes_max transmis");
    assert_eq!(hello[10], "6.1.21", "version de NSO émulée");
    let components = bench.notes_of("prete", "composant");
    assert_eq!(
        components,
        vec![
            vec!["paquet-prete", "c1", "pa.main.C1", ""],
            vec!["paquet-prete", "c2", "pa.main.C2", ""],
        ],
        "composants rendus dans l'ordre de DefinitionVm::composants"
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
    .unwrap_or_else(|_| panic!("launch_vm bloqué"));
    match r {
        Err(CompatError::ProtocolVersion { expected_value, received_entry }) => {
            assert_eq!(expected_value, VERSION_PROTOCOL);
            assert_eq!(received_entry, 2);
        }
        other => panic!("VersionProtocole attendu : {other:?}"),
    }
    let pids = bench.pids("version");
    assert!(!pids.is_empty(), "la VM a été lancée");
    wait_dead(&pids, Duration::from_secs(10)).await;
    for b in bench.notes_of("version", "bonjour") {
        assert_eq!(
            b[0], "7",
            "CODE_ERREUR_VERSION_PROTOCOLE dans BonjourReponse"
        );
    }
    assert!(bench.notes_of("version", "flux_ouvert").is_empty());
    assert!(bench.notes_of("version", "point").is_empty());
    let r = create(
        &bridge,
        context(
            "pt-version",
            "/v{1}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(
        r.is_err(),
        "aucune donnée servie par une VM refusée : {r:?}"
    );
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
        assert_eq!(code, "UNAUTHENTICATED", "{attempt} doit être refusé");
    }
    assert!(
        !bridge
            .points_recorded()
            .iter()
            .any(|p| p.point == "pt-intrus"),
        "aucune donnée acceptée de l'intrus"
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
            "le refus du jeton doit être journalisé (VM nommée)"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let j = log();
    assert!(
        !j.contains(&bogus),
        "le jeton présenté n'est jamais journalisé"
    );
    assert!(!j.contains(&is_true), "le vrai jeton n'est jamais journalisé");
    let spy = Arc::new(Spy::default());
    let r = create(
        &bridge,
        context("pt-jeton-vm", "/j{1}", Vec::new(), spy.clone()),
    )
    .await;
    assert!(r.is_ok(), "la VM légitime sert toujours : {r:?}");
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
    assert_eq!(tokens.len(), 3, "un jeton par lancement");
    for j in &tokens {
        assert!(is_hex_64(j), "jeton de 64 caractères hexadécimaux");
    }
    let uniques: HashSet<&String> = tokens.iter().collect();
    assert_eq!(uniques.len(), 3, "jamais deux fois le même jeton");
    let address = bench.notes_of("jetons", "adresse")[2][0].clone();
    let attempts = intruder(&bench, &address, "jetons", &[&tokens[0], &tokens[1]]).await;
    assert_eq!(attempts.len(), 8);
    for (attempt, code) in attempts.iter().filter(|(n, _)| !n.ends_with("-sans")) {
        assert_eq!(code, "UNAUTHENTICATED", "ancien jeton refusé : {attempt}");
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

    // Dossier créé en 0700, appartenant au serveur.
    let bridge = start(config.clone()).await;
    let m = fs::symlink_metadata(&rep).unwrap_or_else(|e| panic!("dossier du pont absent : {e}"));
    assert!(m.is_dir());
    assert_eq!(m.mode() & 0o777, 0o700, "dossier du pont en 0700");
    assert_eq!(m.uid(), me, "dossier du pont au propriétaire du serveur");
    launch(&bridge, bench.definition("droits", &[])).await;
    wait_ready(&bridge, "droits").await;
    let address = PathBuf::from(&bench.wait_notes("droits", "adresse", 1).await[0][0]);
    assert!(
        address.starts_with(&rep),
        "socket dans le dossier du pont : {}",
        address.display()
    );
    let ms = fs::symlink_metadata(&address).unwrap_or_else(|e| panic!("socket absente : {e}"));
    assert!(ms.file_type().is_socket(), "socket Unix");
    assert_eq!(ms.uid(), me);
    bridge.stop().await;
    drop(bridge);

    // Mauvais droits : refus, rien n'est corrigé.
    let _ = fs::remove_dir_all(&rep);
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&rep)
        .unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&rep, fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
    match PythonBridge::start(config.clone()).await {
        Err(CompatError::InvalidBridgeDirectory { directory, reason }) => {
            assert_eq!(directory, rep);
            assert!(reason.contains("droits"), "raison : {reason}");
        }
        other => panic!("PontRepertoireInvalide attendu : {:?}", other.err()),
    }
    let m = fs::metadata(&rep).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(m.mode() & 0o777, 0o755, "aucun correctif silencieux");

    // Lien symbolique : refus.
    fs::remove_dir_all(&rep).unwrap_or_else(|e| panic!("{e}"));
    let elsewhere = bench.root().join("ailleurs");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&elsewhere)
        .unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&elsewhere, &rep).unwrap_or_else(|e| panic!("{e}"));
    match PythonBridge::start(config.clone()).await {
        Err(CompatError::InvalidBridgeDirectory { reason, .. }) => {
            assert!(reason.contains("lien"), "raison : {reason}");
        }
        other => panic!("PontRepertoireInvalide attendu : {:?}", other.err()),
    }

    // Autre chose qu'un dossier : refus.
    fs::remove_file(&rep).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&rep, b"pas un dossier").unwrap_or_else(|e| panic!("{e}"));
    match PythonBridge::start(config.clone()).await {
        Err(CompatError::InvalidBridgeDirectory { reason, .. }) => {
            assert!(reason.contains("dossier"), "raison : {reason}");
        }
        other => panic!("PontRepertoireInvalide attendu : {:?}", other.err()),
    }

    // Socket périmée d'une exécution précédente : supprimée au démarrage.
    fs::remove_file(&rep).unwrap_or_else(|e| panic!("{e}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&rep)
        .unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&rep, fs::Permissions::from_mode(0o700)).unwrap_or_else(|e| panic!("{e}"));
    let stale = rep.join("vieux.sock");
    drop(
        std::os::unix::net::UnixListener::bind(&stale)
            .unwrap_or_else(|e| panic!("socket périmée : {e}")),
    );
    assert!(stale.exists());
    let bridge = start(config).await;
    assert!(!stale.exists(), "socket périmée supprimée par start");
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
        "aucun nouveau port TCP à l'écoute pour le serveur : {:?}",
        after.difference(&prior).collect::<Vec<_>>()
    );
    for vm in ["tcp-a", "tcp-b"] {
        let pid = bench.pids(vm)[0].to_string();
        assert!(
            listen.intersection(&inodes_sockets(&pid)).next().is_none(),
            "aucun port TCP à l'écoute pour la VM {vm}"
        );
        let address = PathBuf::from(&bench.notes_of(vm, "adresse")[0][0]);
        let m = fs::symlink_metadata(&address).unwrap_or_else(|e| panic!("{e}"));
        assert!(m.file_type().is_socket(), "le pont parle par socket Unix");
    }
    let unix = fs::read_to_string("/proc/net/unix").unwrap_or_default();
    assert!(
        unix.contains(&config_rep(&bench)),
        "sockets Unix du pont à l'écoute"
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
        ("b", "texte avec espaces"),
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
        "écritures reçues dans l'ordre"
    );
    assert_eq!(
        r.properties,
        properties(&[("cle-1", "valeur 1"), ("cle-2", "\u{e9}=2"), ("vide", "")]),
        "propriétés rendues à l'identique"
    );
    let create = bench.wait_notes("ecr", "create", 1).await[0].clone();
    assert_eq!(create[1], "pt-ecr", "point transmis");
    assert_eq!(create[2], "/ex:svc{s1}", "chemin du service transmis");
    assert_ne!(create[3], "0", "identifiant de transaction non nul");
    let received_items: Vec<(String, String)> = create[6..]
        .chunks(2)
        .map(|c| (c[0].clone(), c.get(1).cloned().unwrap_or_default()))
        .collect();
    assert_eq!(received_items, entry, "proplist d'entrée intacte");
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
        bench.notes_of("appels", key)
            .first()
            .cloned()
            .unwrap_or_default()
    };
    assert_eq!(one("session")[0], "0", "OuvrirSession");
    assert_ne!(one("session")[1], "0", "identifiant de session");
    assert_eq!(one("attache")[0], "0", "OuvrirTransaction rattachée");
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
    assert_ne!(one("tx_faux")[0], "0", "transaction inventée : erreur");
    let completed = bench.wait_notes("appels", "tx_finie", 1).await[0].clone();
    assert_ne!(completed[0], "0", "transaction d'un create fini : erreur");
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
        "chaque appel relayé à la transaction du create, rien d'autre"
    );
    let templates = spy
        .templates
        .lock()
        .map(|t| t.clone())
        .unwrap_or_default();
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
    launch(&bridge, bench.definition("cinquante", &["create=paralleles"])).await;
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
            Ok(Err(e)) => panic!("tâche {i} : {e}"),
            Err(_) => panic!("create {i} bloqué"),
        };
        let r = r.unwrap_or_else(|e| panic!("create {i} : {e:?}"));
        assert_eq!(
            r.properties,
            properties(&[("i", &i.to_string()), ("chemin", &path), ("ecrire", "0")]),
            "réponse rattachée à sa demande"
        );
        assert_eq!(
            spy.writes(),
            vec![("/r".to_owned(), path.clone())],
            "écriture rattachée à la bonne transaction"
        );
    }
    let max = bench
        .notes_of("cinquante", "en_vol")
        .iter()
        .filter_map(|n| n[0].parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    assert!(max <= 8, "jamais plus de 8 rappels en vol : {max}");
    assert!(max >= 2, "rappels traités en parallèle (threading) : {max}");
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
        "même identifiant de trace transmis à la VM : {:?}",
        creates[0]
    );
    let t2 = received_list[1]
        .clone()
        .unwrap_or_else(|| panic!("traceparent créé par le serveur : {:?}", creates[1]));
    let t3 = received_list[2]
        .clone()
        .unwrap_or_else(|| panic!("traceparent créé par le serveur : {:?}", creates[2]));
    assert_ne!(t2, "0".repeat(32));
    assert_ne!(t2, t3, "une trace neuve par create sans traceparent");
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
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("arreter_vm : {e:?}"));
    let duration = start.elapsed();
    assert!(
        duration < Duration::from_millis(1800),
        "la VM qui finit en 300 ms n'attend pas tout le délai : {duration:?}"
    );
    let stopping = bench.notes_of("arret-propre", "arret");
    assert_eq!(stopping.len(), 1, "arreter envoyé sur le flux");
    assert_eq!(stopping[0][1], "2000", "délai d'arrêt transmis");
    assert_eq!(
        bench.notes_of("arret-propre", "fin_propre").len(),
        1,
        "fin propre"
    );

    let start = Instant::now();
    tokio::time::timeout(LIMIT, bridge.stop_vm(&stubborn))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("arreter_vm : {e:?}"));
    let duration = start.elapsed();
    assert!(
        duration >= Duration::from_millis(1800),
        "la VM qui ignore arreter a son délai : {duration:?}"
    );
    assert!(
        duration < Duration::from_secs(8),
        "puis elle est tuée : {duration:?}"
    );
    let pids: Vec<u32> = ["arret-propre", "arret-tetue"]
        .iter()
        .flat_map(|vm| bench.pids(vm))
        .collect();
    wait_dead(&pids, Duration::from_secs(5)).await;
    for a in &addresses {
        assert!(!a.exists(), "socket supprimée : {}", a.display());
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
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("arreter_vm : {e:?}"));
    let duration = start.elapsed();
    assert!(
        duration >= Duration::from_millis(800) && duration < Duration::from_secs(5),
        "délai d'arrêt par défaut d'une seconde : {duration:?}"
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
            .unwrap_or_else(|| panic!("ligne « {pattern} » absente du journal du serveur"))
            .to_owned()
    };
    assert!(
        line("STDOUT-COURTE-MARQUE").contains("vm:vmjournal:stdout"),
        "ligne de stdout rattachée à la VM"
    );
    let long = line("STDERR-LONGUE-");
    assert!(long.contains("vm:vmjournal:stderr"));
    assert!(
        !j.contains(&"x".repeat(101)),
        "ligne de stderr tronquée à 100 octets"
    );
    let rpc = line("JOURNAL-RPC-MARQUE");
    assert!(
        rpc.contains("vmjournal") && rpc.contains("paquet-journal"),
        "ligne de Journal rattachée à la VM et au paquet : {rpc}"
    );
    assert!(
        !j.contains(&"y".repeat(101)),
        "Journal tronqué à 100 octets"
    );
    let ctl = line("CTL-");
    assert!(
        !ctl.contains('\u{1b}') && !ctl.contains('\0') && !ctl.contains('\r'),
        "caractères de contrôle remplacés : {ctl:?}"
    );
    let displayed = line("JETON-AFFICHE=");
    assert!(displayed.contains("***"), "jeton masqué : {displayed}");
    assert!(!j.contains(&token), "le jeton n'est jamais journalisé");
    let burst = j.lines().filter(|l| l.contains("RAFALE-")).count();
    assert!(burst >= 1, "une partie de la rafale est journalisée");
    assert!(
        burst <= 200,
        "débit borné (20 lignes par seconde) : {burst} lignes sur 2000"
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
    assert_ne!(address_a, address_b, "une socket par VM");
    assert_ne!(
        bench.env_of("deux-a", "NOS_PONT_JETON"),
        bench.env_of("deux-b", "NOS_PONT_JETON"),
        "un jeton par VM"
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
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    wait_dead(&[pid_a], Duration::from_secs(5)).await;
    assert!(alive(pid_b), "arrêter A ne touche pas B");
    assert_eq!(
        state_of(&bridge, "deux-b").map(|e| e.status),
        Some(VmStatus::Ready)
    );
    let r = create(
        &bridge,
        context(
            "pt-deux-b",
            "/d{2}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "B sert toujours : {r:?}");
    assert_eq!(bench.pids("deux-b").len(), 1, "B jamais relancée");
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
        "exactement six variables"
    );
    assert_eq!(bench.env_of("envvm", "NOS_VM_NOM"), vec!["envvm".to_owned()]);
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
        "chemins du pont en tête, puis ceux du paquet"
    );
    let path = bench.env_of("envvm", "PATH")[0].clone();
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        assert!(!path.contains(&home), "PATH minimal, sans HOME : {path}");
    }
    assert!(!path.contains(".cargo"), "PATH minimal : {path}");
    let cwd = PathBuf::from(&bench.notes_of("envvm", "cwd")[0][0]);
    assert!(
        cwd.starts_with(&rep),
        "dossier courant dans le dossier du pont : {}",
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
    assert_eq!(hello[1], "500", "délai de nouvelle session distinct");
    assert_eq!(hello[2], "900", "délai de requête distinct");
    let session = bench.notes_of("delais", "session")[0].clone();
    assert_eq!(session[0], "0", "OuvrirSession dans son délai");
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
        other => panic!("DelaiDepasse attendu : {other:?}"),
    }
    assert!(
        duration >= Duration::from_millis(800) && duration < Duration::from_secs(6),
        "délai de requête appliqué : {duration:?}"
    );
    let abandon = spy
        .read_abandoned
        .lock()
        .map(|g| *g)
        .unwrap_or_else(|_| panic!("verrou"));
    match abandon {
        Some(t) => assert!(
            t.duration_since(start) < Duration::from_secs(6),
            "Lire lent abandonné au délai"
        ),
        None => panic!("le Lire lent n'a pas été abandonné"),
    }
    let error = state_of(&bridge, "delais")
        .and_then(|e| e.last_error)
        .unwrap_or_else(|| panic!("dernière erreur attendue"));
    assert!(error.class_name.contains("DelaiDepasse"), "{error:?}");
    assert!(
        error.message.contains("requete"),
        "appel nommé « requete » : {error:?}"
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
        other => panic!("lancement de e-echec : {other:?}"),
    }
    wait_ready(&bridge, "e-prete").await;
    wait_ready(&bridge, "e-arretee").await;
    tokio::time::timeout(LIMIT, bridge.stop_vm(&stopped))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    wait_status(&bridge, "e-echec", VmStatus::InFailure, Duration::from_secs(20)).await;

    let states = bridge.vms_state();
    let names: Vec<&str> = states.iter().map(|e| e.id.name()).collect();
    assert_eq!(
        names,
        vec!["e-arretee", "e-echec", "e-prete"],
        "triés par nom"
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
    assert!(failure.relaunches >= 1, "relances comptées : {failure:?}");
    let error = failure
        .last_error
        .clone()
        .unwrap_or_else(|| panic!("dernière erreur de la VM en échec"));
    assert!(!error.class_name.is_empty());

    let text = format!("{states:?}");
    for vm in ["e-prete", "e-arretee", "e-echec"] {
        for token in bench.env_of(vm, "NOS_PONT_JETON") {
            assert!(!text.contains(&token), "jamais le jeton dans l'état");
        }
        for address in bench.notes_of(vm, "adresse") {
            assert!(!text.contains(&address[0]), "jamais l'adresse dans l'état");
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
    assert_eq!(hello[5], "1", "modèle demandé : MULTIPROCESSING");
    assert_eq!(hello[6], "0", "modèle effectif : THREADING");
    let r = create(
        &bridge,
        context(
            "pt-vmmulti",
            "/mp{1}",
            Vec::new(),
            Arc::new(Spy::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(bench.pids("vmmulti").len(), 1, "un seul processus");
    let j = log();
    assert!(
        j.lines().any(|l| l.contains("WARN")
            && l.to_lowercase().contains("multiprocessing")
            && (l.contains("vmmulti") || l.contains("paquet-vmmulti"))),
        "avertissement dans le journal du serveur"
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
        "pt-a déjà pris par une autre VM : refusé"
    );
    assert_eq!(points_other[1][1], "0", "pt-c accepté");

    let points = bridge.points_recorded();
    let names: Vec<&str> = points.iter().map(|p| p.point.as_str()).collect();
    assert_eq!(names, vec!["pt-a", "pt-b", "pt-c"], "triés par point");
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

    let state = state_of(&bridge, "pts").unwrap_or_else(|| panic!("VM pts absente"));
    assert_eq!(state.components.len(), 2);
    assert_eq!(state.components[0].component, "c1");
    assert_eq!(state.components[0].status, VmComponentStatus::Starts);
    assert!(state.components[0].error.is_none());
    assert_eq!(state.components[1].component, "c2");
    assert_eq!(state.components[1].status, VmComponentStatus::InFailure);
    let error = state.components[1]
        .error
        .clone()
        .unwrap_or_else(|| panic!("erreur du composant en échec"));
    assert_eq!(error.class_name, "RuntimeError");
    assert_eq!(error.message, "setup a echoue");
    assert!(error.trace.starts_with("Traceback") && error.trace.contains('\n'));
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
    .unwrap_or_else(|_| panic!("create bloqué"));
    assert!(
        matches!(r, Err(ExternalCallbackError::Absent)),
        "RappelAbsent : {r:?}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        bench.notes_of("inconnu", "create").is_empty(),
        "rien n'est envoyé à une VM"
    );
    bridge.stop().await;
}
