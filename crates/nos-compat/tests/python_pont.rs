//! Tests verrouillés de WP612T : pont gRPC entre le serveur et une VM Python, échanges normaux.
//!
//! Contrat : proposition WP601 § 6 (`agentwork/propositions/contrats/WP601-contrat-j6-compat.md`) et
//! `crates/nos-compat/proto/pont_python.proto`. Les VM de test sont de petits scripts Python écrits par ces
//! tests dans un dossier temporaire ; ils n'utilisent que les talons gRPC `ncs._proto` (WP602) et sont lancés
//! par `DefinitionVm::commande`. Les tests exigent `python3` avec `grpcio` et `protobuf` : s'ils manquent, le
//! test échoue avec un message explicite.
//!
//! Observation : chaque VM écrit des « notes » (une ligne `clé<TAB>valeur...` par événement) dans un fichier
//! du dossier temporaire ; le journal du serveur est capturé par un abonné `tracing` global ; les appels de
//! la VM vers la transaction arrivent dans un espion qui implémente `AccesTransactionService`.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nos_compat::erreurs::ErreurCompat;
use nos_compat::meta_paquet::ModeleRappel;
use nos_compat::python_pont::{
    ComposantPython, ConfigPont, DefinitionVm, EtatVm, IdVm, PontPython, StatutComposantVm,
    StatutVm, VERSION_PROTOCOLE,
};
use nos_services::erreurs::ErreurService;
use nos_services::servicepoint::{
    AccesTransactionService, CapacitesRappel, ContexteRappel, DescriptionNoeud,
    ErreurRappelExterne, FuturRappel, GenreNoeud, LotCles, ParametresTemplate, Proprietes,
    ResultatRappel,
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

/// Processus intrus : appelle la socket d'une VM sans jeton, puis avec les jetons donnés. Écrit
/// `essai<TAB>code` sur sa sortie standard.
const SCRIPT_INTRUS: &str = r##"# Intrus de WP612T, ecrit par les tests (jamais livre).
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
    intrus: PathBuf,
}

impl Banc {
    fn nouveau(etiquette: &str) -> Banc {
        let _ = env_python();
        let _ = capture();
        let dossier = Dossier::nouveau(etiquette);
        let script = dossier.0.join("vm_test.py");
        let intrus = dossier.0.join("intrus.py");
        fs::write(&script, SCRIPT_VM).unwrap_or_else(|e| panic!("écriture du script : {e}"));
        fs::write(&intrus, SCRIPT_INTRUS).unwrap_or_else(|e| panic!("écriture de l'intrus : {e}"));
        fs::create_dir_all(dossier.0.join("etat"))
            .unwrap_or_else(|e| panic!("dossier d'état : {e}"));
        Banc {
            dossier,
            script,
            intrus,
        }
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

    /// Valeur d'environnement vue par chaque lancement de la VM.
    fn env_de(&self, vm: &str, cle: &str) -> Vec<String> {
        self.notes_de(vm, "envval")
            .into_iter()
            .filter(|n| n.first().map(String::as_str) == Some(cle))
            .map(|n| n.get(1).cloned().unwrap_or_default())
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

    fn appels(&self) -> Vec<String> {
        self.appels.lock().map(|a| a.clone()).unwrap_or_default()
    }

    fn ecritures(&self) -> Vec<(String, String)> {
        self.ecritures.lock().map(|a| a.clone()).unwrap_or_default()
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

fn proprietes(couples: &[(&str, &str)]) -> Proprietes {
    couples
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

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

fn composant(paquet: &str, nom: &str, classe: &str) -> ComposantPython {
    ComposantPython {
        paquet: paquet.to_owned(),
        composant: nom.to_owned(),
        classe: classe.to_owned(),
        phase_demarrage: None,
    }
}

fn est_hexa_64(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Lance l'intrus (autre processus) contre une socket ; rend (essai, code gRPC).
async fn intrus(banc: &Banc, adresse: &str, vm: &str, jetons: &[&str]) -> Vec<(String, String)> {
    let py = env_python();
    let pythonpath = py
        .chemins
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(":");
    let mut cmd = tokio::process::Command::new(&py.programme);
    cmd.arg("-B")
        .arg(&banc.intrus)
        .arg(adresse)
        .arg(vm)
        .args(jetons)
        .env_clear()
        .env("PYTHONPATH", pythonpath)
        .env("LANG", "C.UTF-8")
        .kill_on_drop(true);
    let sortie = match tokio::time::timeout(LIMITE, cmd.output()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => panic!("lancement de l'intrus : {e}"),
        Err(_) => panic!("intrus bloqué plus de 30 s"),
    };
    String::from_utf8_lossy(&sortie.stdout)
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .collect()
}

/// Identifiant de trace (32 hexadécimaux) d'un `traceparent` W3C bien formé.
fn trace_id(tp: &str) -> Option<String> {
    let p: Vec<&str> = tp.split('-').collect();
    let hexa = |s: &str, n: usize| s.len() == n && s.chars().all(|c| c.is_ascii_hexdigit());
    if p.len() == 4 && hexa(p[0], 2) && hexa(p[1], 32) && hexa(p[2], 16) && hexa(p[3], 2) {
        Some(p[1].to_owned())
    } else {
        None
    }
}

fn inodes_tcp_en_ecoute() -> HashSet<u64> {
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
    if let Ok(entrees) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for e in entrees.flatten() {
            if let Ok(cible) = fs::read_link(e.path()) {
                let t = cible.to_string_lossy().into_owned();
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
async fn vm_prete_apres_bonjour_et_rappels() {
    let banc = Banc::nouveau("prete");
    let mut config = banc.config();
    config.delai_requete = Duration::from_secs(21);
    config.delai_arret = Duration::from_millis(1500);
    let pont = demarrer(config).await;
    let mut def = banc.definition(
        "prete",
        &["composants=paquet-prete:c1:pa.main.C1:ok;paquet-prete:c2:pa.main.C2:ok"],
    );
    def.composants = vec![
        composant("paquet-prete", "c1", "pa.main.C1"),
        composant("paquet-prete", "c2", "pa.main.C2"),
    ];
    let id = lancer(&pont, def).await;
    assert_eq!(id.nom(), "prete");
    let etat = attendre_statut(&pont, "prete", StatutVm::Prete, Duration::from_secs(3)).await;
    assert_eq!(etat.paquets, vec!["paquet-prete".to_owned()]);
    assert_eq!(etat.relances, 0);
    assert!(etat.derniere_erreur.is_none(), "{etat:?}");
    let bonjour = banc.attendre_notes("prete", "bonjour", 1).await[0].clone();
    assert_eq!(bonjour[0], "0", "Bonjour accepté : {bonjour:?}");
    assert_eq!(bonjour[2], "21000", "delai_requete_ms transmis");
    assert_eq!(bonjour[3], "1500", "delai_arret_ms transmis");
    assert_eq!(bonjour[4], "8", "rappels_simultanes_max transmis");
    assert_eq!(bonjour[10], "6.1.21", "version de NSO émulée");
    let composants = banc.notes_de("prete", "composant");
    assert_eq!(
        composants,
        vec![
            vec!["paquet-prete", "c1", "pa.main.C1", ""],
            vec!["paquet-prete", "c2", "pa.main.C2", ""],
        ],
        "composants rendus dans l'ordre de DefinitionVm::composants"
    );
    assert!(!banc.notes_de("prete", "flux_ouvert").is_empty());
    let statuts: Vec<StatutComposantVm> = etat.composants.iter().map(|c| c.statut).collect();
    assert_eq!(
        statuts,
        vec![StatutComposantVm::Demarre, StatutComposantVm::Demarre]
    );
    pont.arreter().await;
}

// exigence: NSO-PYAPI-VM-06
#[tokio::test(flavor = "multi_thread")]
async fn version_de_protocole_differente_refusee() {
    let banc = Banc::nouveau("version");
    let mut config = banc.config();
    config.echecs_avant_en_echec = 1;
    let pont = demarrer(config).await;
    let r = tokio::time::timeout(
        LIMITE,
        pont.lancer_vm(banc.definition("version", &["version=2"])),
    )
    .await
    .unwrap_or_else(|_| panic!("lancer_vm bloqué"));
    match r {
        Err(ErreurCompat::VersionProtocole { attendue, recue }) => {
            assert_eq!(attendue, VERSION_PROTOCOLE);
            assert_eq!(recue, 2);
        }
        autre => panic!("VersionProtocole attendu : {autre:?}"),
    }
    let pids = banc.pids("version");
    assert!(!pids.is_empty(), "la VM a été lancée");
    attendre_morts(&pids, Duration::from_secs(10)).await;
    for b in banc.notes_de("version", "bonjour") {
        assert_eq!(
            b[0], "7",
            "CODE_ERREUR_VERSION_PROTOCOLE dans BonjourReponse"
        );
    }
    assert!(banc.notes_de("version", "flux_ouvert").is_empty());
    assert!(banc.notes_de("version", "point").is_empty());
    let r = creer(
        &pont,
        contexte(
            "pt-version",
            "/v{1}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(
        r.is_err(),
        "aucune donnée servie par une VM refusée : {r:?}"
    );
    assert!(banc.notes_de("version", "create").is_empty());
    if let Some(e) = etat_de(&pont, "version") {
        assert_ne!(e.statut, StatutVm::Prete);
    }
    pont.arreter().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn jeton_absent_ou_faux_refuse() {
    let banc = Banc::nouveau("jeton");
    let pont = demarrer(banc.config()).await;
    lancer(&pont, banc.definition("jeton-vm", &[])).await;
    attendre_prete(&pont, "jeton-vm").await;
    let adresse = banc.attendre_notes("jeton-vm", "adresse", 1).await[0][0].clone();
    let vrai = banc.env_de("jeton-vm", "NOS_PONT_JETON")[0].clone();
    let faux = "fa1e".repeat(16);
    let essais = intrus(&banc, &adresse, "jeton-vm", &[&faux]).await;
    let noms: Vec<&str> = essais.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        noms,
        vec![
            "bonjour-sans",
            "lire-sans",
            "bonjour-0",
            "lire-0",
            "point-0"
        ]
    );
    for (essai, code) in &essais {
        assert_eq!(code, "UNAUTHENTICATED", "{essai} doit être refusé");
    }
    assert!(
        !pont
            .points_enregistres()
            .iter()
            .any(|p| p.point == "pt-intrus"),
        "aucune donnée acceptée de l'intrus"
    );
    let debut = Instant::now();
    loop {
        let j = journal();
        let vu = j
            .lines()
            .any(|l| l.to_lowercase().contains("jeton") && l.contains("jeton-vm"));
        if vu {
            break;
        }
        assert!(
            debut.elapsed() < Duration::from_secs(10),
            "le refus du jeton doit être journalisé (VM nommée)"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let j = journal();
    assert!(
        !j.contains(&faux),
        "le jeton présenté n'est jamais journalisé"
    );
    assert!(!j.contains(&vrai), "le vrai jeton n'est jamais journalisé");
    let espion = Arc::new(Espion::default());
    let r = creer(
        &pont,
        contexte("pt-jeton-vm", "/j{1}", Vec::new(), espion.clone()),
    )
    .await;
    assert!(r.is_ok(), "la VM légitime sert toujours : {r:?}");
    assert!(!espion.appels().iter().any(|a| a.contains("intrus")));
    pont.arreter().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn jeton_different_a_chaque_lancement() {
    let banc = Banc::nouveau("jetons");
    let pont = demarrer(banc.config()).await;
    lancer(&pont, banc.definition("jetons", &[])).await;
    attendre_prete(&pont, "jetons").await;
    let espion = Arc::new(Espion::default());
    let r = creer(
        &pont,
        contexte("pt-jetons", "/m-kill/1", Vec::new(), espion.clone()),
    )
    .await;
    assert!(
        matches!(r, Err(ErreurRappelExterne::VmMorte { .. })),
        "{r:?}"
    );
    banc.attendre_notes("jetons", "pid", 2).await;
    attendre_prete(&pont, "jetons").await;
    let r = creer(
        &pont,
        contexte("pt-jetons", "/m-exit3/2", Vec::new(), espion.clone()),
    )
    .await;
    assert!(
        matches!(r, Err(ErreurRappelExterne::VmMorte { .. })),
        "{r:?}"
    );
    banc.attendre_notes("jetons", "pid", 3).await;
    attendre_prete(&pont, "jetons").await;
    let jetons = banc.env_de("jetons", "NOS_PONT_JETON");
    assert_eq!(jetons.len(), 3, "un jeton par lancement");
    for j in &jetons {
        assert!(est_hexa_64(j), "jeton de 64 caractères hexadécimaux");
    }
    let uniques: HashSet<&String> = jetons.iter().collect();
    assert_eq!(uniques.len(), 3, "jamais deux fois le même jeton");
    let adresse = banc.notes_de("jetons", "adresse")[2][0].clone();
    let essais = intrus(&banc, &adresse, "jetons", &[&jetons[0], &jetons[1]]).await;
    assert_eq!(essais.len(), 8);
    for (essai, code) in essais.iter().filter(|(n, _)| !n.ends_with("-sans")) {
        assert_eq!(code, "UNAUTHENTICATED", "ancien jeton refusé : {essai}");
    }
    let r = creer(
        &pont,
        contexte("pt-jetons", "/ok/3", Vec::new(), espion.clone()),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    pont.arreter().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn droits_du_repertoire_de_la_socket() {
    let banc = Banc::nouveau("droits");
    let config = banc.config();
    let rep = config.repertoire_pont();
    assert_eq!(rep, banc.racine().join("etat").join("pont"));
    let moi = fs::metadata("/proc/self")
        .unwrap_or_else(|e| panic!("/proc/self : {e}"))
        .uid();

    // Dossier créé en 0700, appartenant au serveur.
    let pont = demarrer(config.clone()).await;
    let m = fs::symlink_metadata(&rep).unwrap_or_else(|e| panic!("dossier du pont absent : {e}"));
    assert!(m.is_dir());
    assert_eq!(m.mode() & 0o777, 0o700, "dossier du pont en 0700");
    assert_eq!(m.uid(), moi, "dossier du pont au propriétaire du serveur");
    lancer(&pont, banc.definition("droits", &[])).await;
    attendre_prete(&pont, "droits").await;
    let adresse = PathBuf::from(&banc.attendre_notes("droits", "adresse", 1).await[0][0]);
    assert!(
        adresse.starts_with(&rep),
        "socket dans le dossier du pont : {}",
        adresse.display()
    );
    let ms = fs::symlink_metadata(&adresse).unwrap_or_else(|e| panic!("socket absente : {e}"));
    assert!(ms.file_type().is_socket(), "socket Unix");
    assert_eq!(ms.uid(), moi);
    pont.arreter().await;
    drop(pont);

    // Mauvais droits : refus, rien n'est corrigé.
    let _ = fs::remove_dir_all(&rep);
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&rep)
        .unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&rep, fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
    match PontPython::demarrer(config.clone()).await {
        Err(ErreurCompat::PontRepertoireInvalide { repertoire, raison }) => {
            assert_eq!(repertoire, rep);
            assert!(raison.contains("droits"), "raison : {raison}");
        }
        autre => panic!("PontRepertoireInvalide attendu : {:?}", autre.err()),
    }
    let m = fs::metadata(&rep).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(m.mode() & 0o777, 0o755, "aucun correctif silencieux");

    // Lien symbolique : refus.
    fs::remove_dir_all(&rep).unwrap_or_else(|e| panic!("{e}"));
    let ailleurs = banc.racine().join("ailleurs");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&ailleurs)
        .unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&ailleurs, &rep).unwrap_or_else(|e| panic!("{e}"));
    match PontPython::demarrer(config.clone()).await {
        Err(ErreurCompat::PontRepertoireInvalide { raison, .. }) => {
            assert!(raison.contains("lien"), "raison : {raison}");
        }
        autre => panic!("PontRepertoireInvalide attendu : {:?}", autre.err()),
    }

    // Autre chose qu'un dossier : refus.
    fs::remove_file(&rep).unwrap_or_else(|e| panic!("{e}"));
    fs::write(&rep, b"pas un dossier").unwrap_or_else(|e| panic!("{e}"));
    match PontPython::demarrer(config.clone()).await {
        Err(ErreurCompat::PontRepertoireInvalide { raison, .. }) => {
            assert!(raison.contains("dossier"), "raison : {raison}");
        }
        autre => panic!("PontRepertoireInvalide attendu : {:?}", autre.err()),
    }

    // Socket périmée d'une exécution précédente : supprimée au démarrage.
    fs::remove_file(&rep).unwrap_or_else(|e| panic!("{e}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&rep)
        .unwrap_or_else(|e| panic!("{e}"));
    fs::set_permissions(&rep, fs::Permissions::from_mode(0o700)).unwrap_or_else(|e| panic!("{e}"));
    let vieille = rep.join("vieux.sock");
    drop(
        std::os::unix::net::UnixListener::bind(&vieille)
            .unwrap_or_else(|e| panic!("socket périmée : {e}")),
    );
    assert!(vieille.exists());
    let pont = demarrer(config).await;
    assert!(!vieille.exists(), "socket périmée supprimée par demarrer");
    pont.arreter().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn aucun_port_tcp_ouvert() {
    let banc = Banc::nouveau("tcp");
    let avant: HashSet<u64> = inodes_tcp_en_ecoute()
        .intersection(&inodes_sockets("self"))
        .copied()
        .collect();
    let pont = demarrer(banc.config()).await;
    lancer(&pont, banc.definition("tcp-a", &[])).await;
    lancer(&pont, banc.definition("tcp-b", &[])).await;
    attendre_prete(&pont, "tcp-a").await;
    attendre_prete(&pont, "tcp-b").await;
    for vm in ["tcp-a", "tcp-b"] {
        let r = creer(
            &pont,
            contexte(
                &format!("pt-{vm}"),
                "/t{1}",
                Vec::new(),
                Arc::new(Espion::default()),
            ),
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
    }
    let ecoute = inodes_tcp_en_ecoute();
    let apres: HashSet<u64> = ecoute
        .intersection(&inodes_sockets("self"))
        .copied()
        .collect();
    assert!(
        apres.is_subset(&avant),
        "aucun nouveau port TCP à l'écoute pour le serveur : {:?}",
        apres.difference(&avant).collect::<Vec<_>>()
    );
    for vm in ["tcp-a", "tcp-b"] {
        let pid = banc.pids(vm)[0].to_string();
        assert!(
            ecoute.intersection(&inodes_sockets(&pid)).next().is_none(),
            "aucun port TCP à l'écoute pour la VM {vm}"
        );
        let adresse = PathBuf::from(&banc.notes_de(vm, "adresse")[0][0]);
        let m = fs::symlink_metadata(&adresse).unwrap_or_else(|e| panic!("{e}"));
        assert!(m.file_type().is_socket(), "le pont parle par socket Unix");
    }
    let unix = fs::read_to_string("/proc/net/unix").unwrap_or_default();
    assert!(
        unix.contains(&config_rep(&banc)),
        "sockets Unix du pont à l'écoute"
    );
    pont.arreter().await;
}

fn config_rep(banc: &Banc) -> String {
    banc.config().repertoire_pont().display().to_string()
}

// exigence: NSO-PYAPI-CBCREATE-01, NSO-PYAPI-CBCREATE-02, NSO-SERVICE-MAPPING-07, NSO-SERVICE-MAPPING-12
#[tokio::test(flavor = "multi_thread")]
async fn create_avec_ecritures_et_proprietes() {
    let banc = Banc::nouveau("ecr");
    let pont = demarrer(banc.config()).await;
    lancer(&pont, banc.definition("ecr", &["create=ecritures"])).await;
    attendre_prete(&pont, "ecr").await;
    let espion = Arc::new(Espion::default());
    let entree = proprietes(&[
        ("a", "1"),
        ("b", "texte avec espaces"),
        ("vide", ""),
        ("unicode", "\u{e9}t\u{e9}=\u{2713}"),
    ]);
    let r = creer(
        &pont,
        contexte("pt-ecr", "/ex:svc{s1}", entree.clone(), espion.clone()),
    )
    .await
    .unwrap_or_else(|e| panic!("create : {e:?}"));
    assert_eq!(
        espion.ecritures(),
        vec![
            ("/ex:a{1}/b".to_owned(), "un".to_owned()),
            ("/ex:a{1}/c".to_owned(), "deux".to_owned()),
        ],
        "écritures reçues dans l'ordre"
    );
    assert_eq!(
        r.proprietes,
        proprietes(&[("cle-1", "valeur 1"), ("cle-2", "\u{e9}=2"), ("vide", "")]),
        "propriétés rendues à l'identique"
    );
    let create = banc.attendre_notes("ecr", "create", 1).await[0].clone();
    assert_eq!(create[1], "pt-ecr", "point transmis");
    assert_eq!(create[2], "/ex:svc{s1}", "chemin du service transmis");
    assert_ne!(create[3], "0", "identifiant de transaction non nul");
    let recues: Vec<(String, String)> = create[6..]
        .chunks(2)
        .map(|c| (c[0].clone(), c.get(1).cloned().unwrap_or_default()))
        .collect();
    assert_eq!(recues, entree, "proplist d'entrée intacte");
    assert_eq!(
        banc.notes_de("ecr", "ecritures"),
        vec![vec!["0".to_owned(), "0".to_owned()]]
    );
    pont.arreter().await;
}

// exigence: NSO-PYAPI-CBCREATE-01
#[tokio::test(flavor = "multi_thread")]
async fn appels_de_la_vm_pendant_un_create() {
    let banc = Banc::nouveau("appels");
    let pont = demarrer(banc.config()).await;
    lancer(&pont, banc.definition("appels", &["create=appels"])).await;
    attendre_prete(&pont, "appels").await;
    let espion = Arc::new(Espion::default());
    let r = creer(
        &pont,
        contexte("pt-appels", "/ex:svc{a}", Vec::new(), espion.clone()),
    )
    .await
    .unwrap_or_else(|e| panic!("create : {e:?}"));
    assert_eq!(r.proprietes, proprietes(&[("fini", "oui")]));
    let un = |cle: &str| {
        banc.notes_de("appels", cle)
            .first()
            .cloned()
            .unwrap_or_default()
    };
    assert_eq!(un("session")[0], "0", "OuvrirSession");
    assert_ne!(un("session")[1], "0", "identifiant de session");
    assert_eq!(un("attache")[0], "0", "OuvrirTransaction rattachée");
    assert_ne!(un("attache")[1], "0");
    assert_eq!(un("lire"), vec!["0", "True", "v-lu"], "Lire");
    assert_eq!(un("ecrire"), vec!["0"], "Ecrire");
    assert_eq!(un("existe"), vec!["0", "True"], "Existe");
    assert_eq!(un("cles"), vec!["0", "False", "a", "b"], "ListerCles");
    assert_eq!(
        un("schema"),
        vec!["0", "liste", "2", "nom"],
        "Schema (liste)"
    );
    assert_eq!(un("template"), vec!["0"], "AppliquerTemplate");
    assert_eq!(un("journal"), vec!["0"], "Journal");
    assert_eq!(un("fermer_tx"), vec!["0"], "FermerTransaction");
    assert_ne!(un("tx_faux")[0], "0", "transaction inventée : erreur");
    let finie = banc.attendre_notes("appels", "tx_finie", 1).await[0].clone();
    assert_ne!(finie[0], "0", "transaction d'un create fini : erreur");
    assert_eq!(
        espion.appels(),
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
    let templates = espion
        .templates
        .lock()
        .map(|t| t.clone())
        .unwrap_or_default();
    assert_eq!(templates.len(), 1);
    assert_eq!(templates[0].nom, "tpl-1");
    assert_eq!(templates[0].variables, proprietes(&[("V", "'x'")]));
    assert_eq!(templates[0].drapeaux, 3);
    pont.arreter().await;
}

// exigence: NSO-PYAPI-VM-05, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn cinquante_create_en_parallele() {
    let banc = Banc::nouveau("cinquante");
    let mut config = banc.config();
    config.rappels_simultanes_max = 8;
    let pont = demarrer(config).await;
    lancer(&pont, banc.definition("cinquante", &["create=paralleles"])).await;
    attendre_prete(&pont, "cinquante").await;
    let rappel = pont.rappel_pour("pt-cinquante");
    let mut taches = Vec::new();
    for i in 0..50u32 {
        let rappel = rappel.clone();
        let espion = Arc::new(Espion::default());
        let chemin = format!("/ex:svc{{{i}}}");
        let ctx = contexte(
            "pt-cinquante",
            &chemin,
            proprietes(&[("i", &i.to_string())]),
            espion.clone(),
        );
        taches.push((
            i,
            chemin,
            espion,
            tokio::spawn(async move { rappel.creer(ctx).await }),
        ));
    }
    for (i, chemin, espion, tache) in taches {
        let r = match tokio::time::timeout(LIMITE, tache).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => panic!("tâche {i} : {e}"),
            Err(_) => panic!("create {i} bloqué"),
        };
        let r = r.unwrap_or_else(|e| panic!("create {i} : {e:?}"));
        assert_eq!(
            r.proprietes,
            proprietes(&[("i", &i.to_string()), ("chemin", &chemin), ("ecrire", "0")]),
            "réponse rattachée à sa demande"
        );
        assert_eq!(
            espion.ecritures(),
            vec![("/r".to_owned(), chemin.clone())],
            "écriture rattachée à la bonne transaction"
        );
    }
    let max = banc
        .notes_de("cinquante", "en_vol")
        .iter()
        .filter_map(|n| n[0].parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    assert!(max <= 8, "jamais plus de 8 rappels en vol : {max}");
    assert!(max >= 2, "rappels traités en parallèle (threading) : {max}");
    assert_eq!(banc.notes_de("cinquante", "create").len(), 50);
    pont.arreter().await;
}

// exigence: BRIEF-SIG-4
#[tokio::test(flavor = "multi_thread")]
async fn traceparent_propage() {
    let banc = Banc::nouveau("trace");
    let pont = demarrer(banc.config()).await;
    lancer(&pont, banc.definition("trace", &[])).await;
    attendre_prete(&pont, "trace").await;
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let mut ctx = contexte("pt-trace", "/t{1}", Vec::new(), Arc::new(Espion::default()));
    ctx.traceparent = Some(tp.to_owned());
    assert!(creer(&pont, ctx).await.is_ok());
    for i in 2..4 {
        let ctx = contexte(
            "pt-trace",
            &format!("/t{{{i}}}"),
            Vec::new(),
            Arc::new(Espion::default()),
        );
        assert!(creer(&pont, ctx).await.is_ok());
    }
    let creates = banc.attendre_notes("trace", "create", 3).await;
    let recus: Vec<Option<String>> = creates.iter().map(|c| trace_id(&c[4])).collect();
    assert_eq!(
        recus[0].as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736"),
        "même identifiant de trace transmis à la VM : {:?}",
        creates[0]
    );
    let t2 = recus[1]
        .clone()
        .unwrap_or_else(|| panic!("traceparent créé par le serveur : {:?}", creates[1]));
    let t3 = recus[2]
        .clone()
        .unwrap_or_else(|| panic!("traceparent créé par le serveur : {:?}", creates[2]));
    assert_ne!(t2, "0".repeat(32));
    assert_ne!(t2, t3, "une trace neuve par create sans traceparent");
    pont.arreter().await;
}

// exigence: NSO-PYAPI-DELAI-04
#[tokio::test(flavor = "multi_thread")]
async fn arret_d_une_vm_delai_configurable() {
    let banc = Banc::nouveau("arret");
    let mut config = banc.config();
    config.delai_arret = Duration::from_secs(2);
    let pont = demarrer(config).await;
    let propre = lancer(&pont, banc.definition("arret-propre", &["arret_ms=300"])).await;
    let tetue = lancer(&pont, banc.definition("arret-tetue", &["arret=ignorer"])).await;
    attendre_prete(&pont, "arret-propre").await;
    attendre_prete(&pont, "arret-tetue").await;
    let adresses: Vec<PathBuf> = ["arret-propre", "arret-tetue"]
        .iter()
        .map(|vm| PathBuf::from(&banc.notes_de(vm, "adresse")[0][0]))
        .collect();

    let debut = Instant::now();
    tokio::time::timeout(LIMITE, pont.arreter_vm(&propre))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("arreter_vm : {e:?}"));
    let duree = debut.elapsed();
    assert!(
        duree < Duration::from_millis(1800),
        "la VM qui finit en 300 ms n'attend pas tout le délai : {duree:?}"
    );
    let arret = banc.notes_de("arret-propre", "arret");
    assert_eq!(arret.len(), 1, "arreter envoyé sur le flux");
    assert_eq!(arret[0][1], "2000", "délai d'arrêt transmis");
    assert_eq!(
        banc.notes_de("arret-propre", "fin_propre").len(),
        1,
        "fin propre"
    );

    let debut = Instant::now();
    tokio::time::timeout(LIMITE, pont.arreter_vm(&tetue))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("arreter_vm : {e:?}"));
    let duree = debut.elapsed();
    assert!(
        duree >= Duration::from_millis(1800),
        "la VM qui ignore arreter a son délai : {duree:?}"
    );
    assert!(
        duree < Duration::from_secs(8),
        "puis elle est tuée : {duree:?}"
    );
    let pids: Vec<u32> = ["arret-propre", "arret-tetue"]
        .iter()
        .flat_map(|vm| banc.pids(vm))
        .collect();
    attendre_morts(&pids, Duration::from_secs(5)).await;
    for a in &adresses {
        assert!(!a.exists(), "socket supprimée : {}", a.display());
    }
    for vm in ["arret-propre", "arret-tetue"] {
        assert_eq!(
            etat_de(&pont, vm).map(|e| e.statut),
            Some(StatutVm::Arretee)
        );
    }
    assert!(matches!(
        pont.arreter_vm(&IdVm::nouveau("inconnue")).await,
        Err(ErreurCompat::VmInconnue { .. })
    ));
    pont.arreter().await;
}

// exigence: NSO-PYAPI-DELAI-04
#[tokio::test(flavor = "multi_thread")]
async fn delai_d_arret_par_defaut_une_seconde() {
    let banc = Banc::nouveau("defaut");
    let defaut = ConfigPont::default();
    assert_eq!(defaut.delai_arret, Duration::from_secs(1));
    let config = ConfigPont {
        repertoire_etat: banc.racine().join("etat"),
        chemins_python_pont: env_python().chemins.clone(),
        ..ConfigPont::default()
    };
    let pont = demarrer(config).await;
    let id = lancer(&pont, banc.definition("defaut", &["arret=ignorer"])).await;
    attendre_prete(&pont, "defaut").await;
    let debut = Instant::now();
    tokio::time::timeout(LIMITE, pont.arreter_vm(&id))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("arreter_vm : {e:?}"));
    let duree = debut.elapsed();
    assert!(
        duree >= Duration::from_millis(800) && duree < Duration::from_secs(5),
        "délai d'arrêt par défaut d'une seconde : {duree:?}"
    );
    assert_eq!(banc.notes_de("defaut", "arret")[0][1], "1000");
    attendre_morts(&banc.pids("defaut"), Duration::from_secs(5)).await;
    pont.arreter().await;
}

// exigence: NSO-PYAPI-LOG-05
#[tokio::test(flavor = "multi_thread")]
async fn journal_de_la_vm_borne() {
    let banc = Banc::nouveau("journal");
    let mut config = banc.config();
    config.taille_max_ligne_journal = 100;
    config.debit_journal_max = 20;
    let pont = demarrer(config).await;
    lancer(&pont, banc.definition("vmjournal", &["sortie=journal"])).await;
    attendre_prete(&pont, "vmjournal").await;
    banc.attendre_notes("vmjournal", "journal_fini", 1).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let jeton = banc.env_de("vmjournal", "NOS_PONT_JETON")[0].clone();
    let j = journal();
    let ligne = |motif: &str| -> String {
        j.lines()
            .find(|l| l.contains(motif))
            .unwrap_or_else(|| panic!("ligne « {motif} » absente du journal du serveur"))
            .to_owned()
    };
    assert!(
        ligne("STDOUT-COURTE-MARQUE").contains("vm:vmjournal:stdout"),
        "ligne de stdout rattachée à la VM"
    );
    let longue = ligne("STDERR-LONGUE-");
    assert!(longue.contains("vm:vmjournal:stderr"));
    assert!(
        !j.contains(&"x".repeat(101)),
        "ligne de stderr tronquée à 100 octets"
    );
    let rpc = ligne("JOURNAL-RPC-MARQUE");
    assert!(
        rpc.contains("vmjournal") && rpc.contains("paquet-journal"),
        "ligne de Journal rattachée à la VM et au paquet : {rpc}"
    );
    assert!(
        !j.contains(&"y".repeat(101)),
        "Journal tronqué à 100 octets"
    );
    let ctl = ligne("CTL-");
    assert!(
        !ctl.contains('\u{1b}') && !ctl.contains('\0') && !ctl.contains('\r'),
        "caractères de contrôle remplacés : {ctl:?}"
    );
    let affiche = ligne("JETON-AFFICHE=");
    assert!(affiche.contains("***"), "jeton masqué : {affiche}");
    assert!(!j.contains(&jeton), "le jeton n'est jamais journalisé");
    let rafale = j.lines().filter(|l| l.contains("RAFALE-")).count();
    assert!(rafale >= 1, "une partie de la rafale est journalisée");
    assert!(
        rafale <= 200,
        "débit borné (20 lignes par seconde) : {rafale} lignes sur 2000"
    );
    pont.arreter().await;
}

// exigence: NSO-PYAPI-VM-03, NSO-PYAPI-VM-06
#[tokio::test(flavor = "multi_thread")]
async fn deux_vm_independantes() {
    let banc = Banc::nouveau("deux");
    let pont = demarrer(banc.config()).await;
    let a = lancer(&pont, banc.definition("deux-a", &[])).await;
    lancer(&pont, banc.definition("deux-b", &[])).await;
    attendre_prete(&pont, "deux-a").await;
    attendre_prete(&pont, "deux-b").await;
    let adresse_a = banc.notes_de("deux-a", "adresse")[0][0].clone();
    let adresse_b = banc.notes_de("deux-b", "adresse")[0][0].clone();
    assert_ne!(adresse_a, adresse_b, "une socket par VM");
    assert_ne!(
        banc.env_de("deux-a", "NOS_PONT_JETON"),
        banc.env_de("deux-b", "NOS_PONT_JETON"),
        "un jeton par VM"
    );
    for vm in ["deux-a", "deux-b"] {
        let r = creer(
            &pont,
            contexte(
                &format!("pt-{vm}"),
                "/d{1}",
                Vec::new(),
                Arc::new(Espion::default()),
            ),
        )
        .await
        .unwrap_or_else(|e| panic!("{vm} : {e:?}"));
        assert!(r.proprietes.contains(&("vm".to_owned(), vm.to_owned())));
    }
    let pid_a = banc.pids("deux-a")[0];
    let pid_b = banc.pids("deux-b")[0];
    tokio::time::timeout(LIMITE, pont.arreter_vm(&a))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    attendre_morts(&[pid_a], Duration::from_secs(5)).await;
    assert!(vivant(pid_b), "arrêter A ne touche pas B");
    assert_eq!(
        etat_de(&pont, "deux-b").map(|e| e.statut),
        Some(StatutVm::Prete)
    );
    let r = creer(
        &pont,
        contexte(
            "pt-deux-b",
            "/d{2}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "B sert toujours : {r:?}");
    assert_eq!(banc.pids("deux-b").len(), 1, "B jamais relancée");
    pont.arreter().await;
}

// exigence: BRIEF-SEC-1, BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread")]
async fn environnement_de_la_vm() {
    let banc = Banc::nouveau("env");
    let config = banc.config();
    let rep = config.repertoire_pont();
    let pont = demarrer(config).await;
    let dossier_paquet = banc.racine().join("paquet-python");
    fs::create_dir_all(&dossier_paquet).unwrap_or_else(|e| panic!("{e}"));
    let mut def = banc.definition("envvm", &[]);
    def.python_path = vec![dossier_paquet.clone()];
    lancer(&pont, def).await;
    attendre_prete(&pont, "envvm").await;
    let cles = banc.notes_de("envvm", "env")[0].clone();
    assert_eq!(
        cles,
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
    assert_eq!(banc.env_de("envvm", "NOS_VM_NOM"), vec!["envvm".to_owned()]);
    assert!(!banc.env_de("envvm", "LANG")[0].is_empty());
    let mut attendu: Vec<String> = env_python()
        .chemins
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    attendu.push(dossier_paquet.display().to_string());
    let pythonpath: Vec<String> = banc.env_de("envvm", "PYTHONPATH")[0]
        .split(':')
        .map(str::to_owned)
        .collect();
    assert_eq!(
        pythonpath, attendu,
        "chemins du pont en tête, puis ceux du paquet"
    );
    let path = banc.env_de("envvm", "PATH")[0].clone();
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        assert!(!path.contains(&home), "PATH minimal, sans HOME : {path}");
    }
    assert!(!path.contains(".cargo"), "PATH minimal : {path}");
    let cwd = PathBuf::from(&banc.notes_de("envvm", "cwd")[0][0]);
    assert!(
        cwd.starts_with(&rep),
        "dossier courant dans le dossier du pont : {}",
        cwd.display()
    );

    let mut deux_points = banc.definition("envdeuxpoints", &[]);
    deux_points.python_path = vec![PathBuf::from("/tmp/a:b")];
    assert!(matches!(
        pont.lancer_vm(deux_points).await,
        Err(ErreurCompat::VmDemarrage { .. })
    ));
    let mut relatif = banc.definition("envrelatif", &[]);
    relatif.python_path = vec![PathBuf::from("relatif/python")];
    assert!(matches!(
        pont.lancer_vm(relatif).await,
        Err(ErreurCompat::VmDemarrage { .. })
    ));
    assert!(banc.pids("envdeuxpoints").is_empty() && banc.pids("envrelatif").is_empty());
    pont.arreter().await;
}

// exigence: NSO-PYAPI-DELAI-01
#[tokio::test(flavor = "multi_thread")]
async fn delais_de_requete_et_de_nouvelle_session() {
    let banc = Banc::nouveau("delais");
    let mut config = banc.config();
    config.delai_nouvelle_session = Duration::from_millis(500);
    config.delai_requete = Duration::from_millis(900);
    let pont = demarrer(config).await;
    lancer(&pont, banc.definition("delais", &["session=1"])).await;
    attendre_prete(&pont, "delais").await;
    let bonjour = banc.notes_de("delais", "bonjour")[0].clone();
    assert_eq!(bonjour[1], "500", "délai de nouvelle session distinct");
    assert_eq!(bonjour[2], "900", "délai de requête distinct");
    let session = banc.notes_de("delais", "session")[0].clone();
    assert_eq!(session[0], "0", "OuvrirSession dans son délai");
    assert_ne!(session[1], "0");

    let espion = Arc::new(Espion {
        lenteur_lire: Some(Duration::from_secs(10)),
        ..Espion::default()
    });
    let debut = Instant::now();
    let r = creer(
        &pont,
        contexte("pt-delais", "/m-lire_lent/1", Vec::new(), espion.clone()),
    )
    .await;
    let duree = debut.elapsed();
    match r {
        Err(ErreurRappelExterne::DelaiDepasse { delai_ms }) => assert_eq!(delai_ms, 900),
        autre => panic!("DelaiDepasse attendu : {autre:?}"),
    }
    assert!(
        duree >= Duration::from_millis(800) && duree < Duration::from_secs(6),
        "délai de requête appliqué : {duree:?}"
    );
    let abandon = espion
        .lire_abandonne
        .lock()
        .map(|g| *g)
        .unwrap_or_else(|_| panic!("verrou"));
    match abandon {
        Some(t) => assert!(
            t.duration_since(debut) < Duration::from_secs(6),
            "Lire lent abandonné au délai"
        ),
        None => panic!("le Lire lent n'a pas été abandonné"),
    }
    let erreur = etat_de(&pont, "delais")
        .and_then(|e| e.derniere_erreur)
        .unwrap_or_else(|| panic!("dernière erreur attendue"));
    assert!(erreur.classe.contains("DelaiDepasse"), "{erreur:?}");
    assert!(
        erreur.message.contains("requete"),
        "appel nommé « requete » : {erreur:?}"
    );
    assert!(pont.compteurs().delais_depasses >= 1);
    pont.arreter().await;
}

// exigence: NSO-PYAPI-VM-08, BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread")]
async fn etat_vms_expose_les_champs() {
    let banc = Banc::nouveau("etat");
    let mut config = banc.config();
    config.echecs_avant_en_echec = 3;
    let pont = demarrer(config).await;
    let mut def = banc.definition_paquets(
        "e-prete",
        &["pa", "pb"],
        &["composants=pa:c1:pa.main.C1:ok"],
    );
    def.composants = vec![composant("pa", "c1", "pa.main.C1")];
    lancer(&pont, def).await;
    let arretee = lancer(&pont, banc.definition("e-arretee", &[])).await;
    match tokio::time::timeout(
        LIMITE,
        pont.lancer_vm(banc.definition("e-echec", &["apres_bonjour=crash"])),
    )
    .await
    {
        Ok(Ok(_)) | Ok(Err(ErreurCompat::VmDemarrage { .. })) => {}
        autre => panic!("lancement de e-echec : {autre:?}"),
    }
    attendre_prete(&pont, "e-prete").await;
    attendre_prete(&pont, "e-arretee").await;
    tokio::time::timeout(LIMITE, pont.arreter_vm(&arretee))
        .await
        .unwrap_or_else(|_| panic!("arreter_vm bloqué"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    attendre_statut(&pont, "e-echec", StatutVm::EnEchec, Duration::from_secs(20)).await;

    let etats = pont.etat_vms();
    let noms: Vec<&str> = etats.iter().map(|e| e.id.nom()).collect();
    assert_eq!(
        noms,
        vec!["e-arretee", "e-echec", "e-prete"],
        "triés par nom"
    );
    let prete = &etats[2];
    assert_eq!(prete.statut, StatutVm::Prete);
    assert_eq!(prete.paquets, vec!["pa".to_owned(), "pb".to_owned()]);
    assert_eq!(prete.relances, 0);
    assert!(prete.derniere_erreur.is_none());
    assert_eq!(prete.composants.len(), 1);
    assert_eq!(prete.composants[0].paquet, "pa");
    assert_eq!(prete.composants[0].composant, "c1");
    assert_eq!(prete.composants[0].classe, "pa.main.C1");
    assert_eq!(prete.composants[0].statut, StatutComposantVm::Demarre);
    assert!(prete.composants[0].erreur.is_none());
    assert_eq!(etats[0].statut, StatutVm::Arretee);
    let echec = &etats[1];
    assert_eq!(echec.statut, StatutVm::EnEchec);
    assert!(echec.relances >= 1, "relances comptées : {echec:?}");
    let erreur = echec
        .derniere_erreur
        .clone()
        .unwrap_or_else(|| panic!("dernière erreur de la VM en échec"));
    assert!(!erreur.classe.is_empty());

    let texte = format!("{etats:?}");
    for vm in ["e-prete", "e-arretee", "e-echec"] {
        for jeton in banc.env_de(vm, "NOS_PONT_JETON") {
            assert!(!texte.contains(&jeton), "jamais le jeton dans l'état");
        }
        for adresse in banc.notes_de(vm, "adresse") {
            assert!(!texte.contains(&adresse[0]), "jamais l'adresse dans l'état");
        }
    }
    pont.arreter().await;
}

// exigence: NSO-PYAPI-VM-05
#[tokio::test(flavor = "multi_thread")]
async fn multiprocessing_traite_en_threading() {
    let banc = Banc::nouveau("multi");
    let pont = demarrer(banc.config()).await;
    let mut def = banc.definition("vmmulti", &[]);
    def.modele_rappel = ModeleRappel::Multiprocessing;
    lancer(&pont, def).await;
    attendre_prete(&pont, "vmmulti").await;
    let bonjour = banc.notes_de("vmmulti", "bonjour")[0].clone();
    assert_eq!(bonjour[5], "1", "modèle demandé : MULTIPROCESSING");
    assert_eq!(bonjour[6], "0", "modèle effectif : THREADING");
    let r = creer(
        &pont,
        contexte(
            "pt-vmmulti",
            "/mp{1}",
            Vec::new(),
            Arc::new(Espion::default()),
        ),
    )
    .await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(banc.pids("vmmulti").len(), 1, "un seul processus");
    let j = journal();
    assert!(
        j.lines().any(|l| l.contains("WARN")
            && l.to_lowercase().contains("multiprocessing")
            && (l.contains("vmmulti") || l.contains("paquet-vmmulti"))),
        "avertissement dans le journal du serveur"
    );
    pont.arreter().await;
}

// exigence: NSO-PYAPI-VM-04, NSO-PYAPI-VM-07
#[tokio::test(flavor = "multi_thread")]
async fn enregistrement_des_points_et_etat_des_composants() {
    let banc = Banc::nouveau("points");
    let pont = demarrer(banc.config()).await;
    let mut def = banc.definition_paquets(
        "pts",
        &["pa"],
        &[
            "points=pt-a:pa.main.A:1:0;pt-b:pa.main.B:0:1",
            "composants=pa:c1:pa.main.C1:ok;pa:c2:pa.main.C2:echec",
        ],
    );
    def.composants = vec![
        composant("pa", "c1", "pa.main.C1"),
        composant("pa", "c2", "pa.main.C2"),
    ];
    lancer(&pont, def).await;
    attendre_prete(&pont, "pts").await;
    lancer(
        &pont,
        banc.definition_paquets(
            "pts-autre",
            &["pb"],
            &["points=pt-a:pb.main.X:0:0;pt-c:pb.main.C:0:0"],
        ),
    )
    .await;
    attendre_prete(&pont, "pts-autre").await;
    let points_autre = banc.notes_de("pts-autre", "point");
    assert_eq!(points_autre.len(), 2);
    assert_ne!(
        points_autre[0][1], "0",
        "pt-a déjà pris par une autre VM : refusé"
    );
    assert_eq!(points_autre[1][1], "0", "pt-c accepté");

    let points = pont.points_enregistres();
    let noms: Vec<&str> = points.iter().map(|p| p.point.as_str()).collect();
    assert_eq!(noms, vec!["pt-a", "pt-b", "pt-c"], "triés par point");
    assert_eq!(points[0].vm, IdVm::nouveau("pts"));
    assert_eq!(points[0].classe, "pa.main.A");
    assert!(points[0].pre_modification && !points[0].post_modification);
    assert_eq!(points[1].vm, IdVm::nouveau("pts"));
    assert!(!points[1].pre_modification && points[1].post_modification);
    assert_eq!(points[2].vm, IdVm::nouveau("pts-autre"));
    assert_eq!(
        pont.rappel_pour("pt-a").capacites(),
        CapacitesRappel {
            pre_modification: true,
            post_modification: false
        }
    );
    assert_eq!(
        pont.rappel_pour("pt-b").capacites(),
        CapacitesRappel {
            pre_modification: false,
            post_modification: true
        }
    );
    for point in ["pt-a", "pt-b"] {
        let r = creer(
            &pont,
            contexte(point, "/p{1}", Vec::new(), Arc::new(Espion::default())),
        )
        .await;
        assert!(r.is_ok(), "{point} : {r:?}");
    }
    let servis: Vec<String> = banc
        .notes_de("pts", "create")
        .iter()
        .map(|c| c[1].clone())
        .collect();
    assert_eq!(servis, vec!["pt-a".to_owned(), "pt-b".to_owned()]);
    assert!(banc.notes_de("pts-autre", "create").is_empty());

    let etat = etat_de(&pont, "pts").unwrap_or_else(|| panic!("VM pts absente"));
    assert_eq!(etat.composants.len(), 2);
    assert_eq!(etat.composants[0].composant, "c1");
    assert_eq!(etat.composants[0].statut, StatutComposantVm::Demarre);
    assert!(etat.composants[0].erreur.is_none());
    assert_eq!(etat.composants[1].composant, "c2");
    assert_eq!(etat.composants[1].statut, StatutComposantVm::EnEchec);
    let erreur = etat.composants[1]
        .erreur
        .clone()
        .unwrap_or_else(|| panic!("erreur du composant en échec"));
    assert_eq!(erreur.classe, "RuntimeError");
    assert_eq!(erreur.message, "setup a echoue");
    assert!(erreur.trace.starts_with("Traceback") && erreur.trace.contains('\n'));
    pont.arreter().await;
}

// exigence: NSO-SERVICE-MAPPING-07
#[tokio::test(flavor = "multi_thread")]
async fn rappel_pour_point_inconnu() {
    let banc = Banc::nouveau("inconnu");
    let pont = demarrer(banc.config()).await;
    lancer(&pont, banc.definition("inconnu", &[])).await;
    attendre_prete(&pont, "inconnu").await;
    let rappel = pont.rappel_pour("absent");
    assert_eq!(rappel.capacites(), CapacitesRappel::default());
    let r = tokio::time::timeout(
        LIMITE,
        rappel.creer(contexte(
            "absent",
            "/x{1}",
            Vec::new(),
            Arc::new(Espion::default()),
        )),
    )
    .await
    .unwrap_or_else(|_| panic!("create bloqué"));
    assert!(
        matches!(r, Err(ErreurRappelExterne::Absent)),
        "RappelAbsent : {r:?}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        banc.notes_de("inconnu", "create").is_empty(),
        "rien n'est envoyé à une VM"
    );
    pont.arreter().await;
}
