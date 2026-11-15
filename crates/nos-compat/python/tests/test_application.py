"""Tests verrouilles de `ncs.application`, `ncs.template`, `ncs.log` et du demarrage de la VM (WP615T).

La VM Python est lancee comme le fera le serveur : un PROCESSUS SEPARE
`python3 -s -B -c "import ncs.application as a; a._demarrer_vm()"`, avec `NOS_PONT_ADRESSE`,
`NOS_PONT_JETON`, `NOS_VM_NOM` (fixture `environnement_pont`) et un `PYTHONPATH` qui donne le
dossier de `ncs`, les dependances du pont puis le dossier `python/` d'un mini paquet ECRIT PAR LE
TEST dans un dossier temporaire. Le faux serveur de `conftest.py` (WP613T, non modifie) joue le
pont : ce fichier complete seulement son INSTANCE (reponse de `Bonjour`, rattachement a la
transaction d'un service, modele d'essai), sans definir de second serveur.

Ce que fait le code du paquet d'essai est note, ligne par ligne, en JSON dans le fichier donne par
`NOS_TEST_SORTIE` (fonction `noter`) : c'est le temoin de ce qui se passe dans la VM.

Conventions retenues (voir le rapport `agentwork/reports/wp615t.md`) :
  - transaction d'un rappel : la VM cite l'identifiant de la transaction du service recu dans la
    demande, directement ou par `OuvrirTransaction(rattachee_a=...)` ; ce faux serveur rend alors
    le MEME identifiant. Jamais `OuvrirSession`, jamais `OuvrirTransaction(base=...)`.
  - journal : niveau par defaut `info` (selon le contrat de compatibilité) ; les lignes `debug` ne partent pas.
  - `op` des rappels de modification : valeurs documentees de NSO (creation 0, mise a jour 1,
    suppression 2).
Ils sont rouges tant que WP615 (et WP613, WP614) n'ont pas ecrit les corps (`NotImplementedError`).
Ecrit par le projet : aucun code, texte ou exemple de NSO ; donnees et noms inventes.
"""

import json
import os
import re
import site
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import google.protobuf
import grpc
import pytest

import ncs
import ncs.application
import ncs.cdb
import ncs.dp
import ncs.log
import ncs.maagic
import ncs.maapi
import ncs.template
from ncs._proto import pont_python_pb2 as pb

SUFFIXE = "non pris en charge par NOS"
RACINE_PYTHON = str(Path(__file__).resolve().parent.parent)
DELAI = 5  # secondes : attente la plus longue de chaque etape
TP_A = "00-0123456789abcdef0123456789abcdef-0011223344556677-01"
TP_B = "00-fedcba9876543210fedcba9876543210-8899aabbccddeeff-01"

# ---------------------------------------------------------------------------------------------
# Chemins : forme canonique (prefixe de module a chaque pas), comme dans test_maagic.py
# ---------------------------------------------------------------------------------------------

_PAS = re.compile(r'/([^/{]*)(\{(?:"[^"]*"|[^}])*\})?')


def _canon(chemin):
    """Forme canonique d'un chemin de cles : prefixe de module a CHAQUE pas."""
    chemin = str(chemin)
    if chemin in ("", "/"):
        return "/"
    sortie = []
    module = None
    for m in _PAS.finditer(chemin):
        nom = m.group(1)
        if ":" in nom:
            module, nom = nom.split(":", 1)
        sortie.append("/%s:%s%s" % (module, nom, m.group(2) or ""))
    return "".join(sortie)


class _Donnees(dict):
    """Donnees du faux serveur : chaque cle est ramenee a la forme canonique."""

    def __contains__(self, chemin):
        return dict.__contains__(self, _canon(chemin))

    def __getitem__(self, chemin):
        return dict.__getitem__(self, _canon(chemin))

    def __setitem__(self, chemin, valeur):
        dict.__setitem__(self, _canon(chemin), valeur)

    def __delitem__(self, chemin):
        dict.__delitem__(self, _canon(chemin))

    def get(self, chemin, defaut=None):
        return dict.get(self, _canon(chemin), defaut)

    def pop(self, chemin, *defaut):
        return dict.pop(self, _canon(chemin), *defaut)


class _Modele(dict):
    """Schema du faux serveur : la recherche ramene le chemin demande a la forme canonique."""

    def get(self, chemin, defaut=None):
        return dict.get(self, _canon(chemin), defaut)


_NS = {"ncs": "urn:nos-test:ncs", "sv": "urn:nos-test:sv", "ex": "urn:nos-test:ex"}


def _modele():
    """Modele d'essai invente : equipements (`ncs`), un service (`sv`), une config d'equipement (`ex`)."""
    m = {}

    def n(chemin, genre, type_yang="", enfants=(), cles=()):
        canon = _canon(chemin)
        module, nom = canon.rsplit("/", 1)[-1].split(":", 1)
        m[canon] = {"nom": nom, "espace_de_noms": _NS[module], "genre": genre, "type_yang": type_yang,
                    "cles": list(cles), "enfants": list(enfants), "presence": False, "config": True}

    m["/"] = {"nom": "", "espace_de_noms": "", "genre": "autre", "type_yang": "", "cles": [],
              "enfants": ["ncs:devices", "sv:svc"], "presence": False, "config": True}
    n("/ncs:devices", "conteneur", enfants=["device"])
    d = "/ncs:devices/device"
    n(d, "liste", cles=["name"], enfants=["name", "address", "device-type", "config"])
    n(d + "/name", "feuille", "string")
    n(d + "/address", "feuille", "string")
    genres = ["cli", "netconf", "generic", "snmp"]
    n(d + "/device-type", "conteneur", enfants=["ne-type"] + genres)
    n(d + "/device-type/ne-type", "autre", "choice", enfants=genres)
    for g in genres:
        n(d + "/device-type/ne-type/" + g, "autre", "case", enfants=[g])
        for base in (d + "/device-type/" + g, d + "/device-type/ne-type/" + g + "/" + g):
            n(base, "conteneur", enfants=["ned-id"])
            n(base + "/ned-id", "feuille", "identityref")
    n(d + "/config", "conteneur", enfants=["ex:sys"])
    n(d + "/config/ex:sys", "conteneur", enfants=["hostname", "iface"])
    n(d + "/config/ex:sys/hostname", "feuille", "string")
    n(d + "/config/ex:sys/iface", "liste", cles=["name"], enfants=["name", "mtu"])
    n(d + "/config/ex:sys/iface/name", "feuille", "string")
    n(d + "/config/ex:sys/iface/mtu", "feuille", "uint16")
    n("/sv:svc", "liste", cles=["name"], enfants=["name", "vlan", "device"])
    n("/sv:svc/name", "feuille", "string")
    n("/sv:svc/vlan", "feuille", "uint16")
    n("/sv:svc/device", "feuille", "string")
    return m


_DONNEES = {
    "/ncs:devices/device{pe1}/name": "pe1",
    "/ncs:devices/device{pe1}/device-type/cli/ned-id": "exned-1.0:exned-1.0",
    "/ncs:devices/device{pe2}/name": "pe2",
    "/ncs:devices/device{pe2}/device-type/netconf/ned-id": "exnc-2.1:exnc-2.1",
    "/ncs:devices/device{pe3}/name": "pe3",
    "/ncs:devices/device{pe3}/address": "192.0.2.3",
    "/sv:svc{a}/name": "a",
    "/sv:svc{a}/device": "pe1",
    "/sv:svc{b}/name": "b",
    "/sv:svc{b}/device": "pe2",
    "/sv:svc{bad}/name": "bad",
}


def _preparer(faux):
    """Complete l'INSTANCE du faux serveur : modele d'essai, donnees, rattachement aux transactions
    des services (le serveur rend l'identifiant de la transaction du service)."""
    faux.charger_modele(_modele())
    faux._modele = _Modele(faux._modele)
    faux.donnees = _Donnees()
    for chemin, valeur in _DONNEES.items():
        faux.donnees[chemin] = valeur
    faux.transactions_service = set()

    def existe(chemin):
        c = _canon(chemin)
        return c in faux.donnees or any(
            k.startswith(c + "/") or k.startswith(c + "{") for k in list(faux.donnees))

    faux._existe = existe
    ouvrir_base = faux._rpc_OuvrirTransaction
    fermer_base = faux._rpc_FermerTransaction

    def ouvrir(requete, contexte):
        if requete.WhichOneof("cible") == "rattachee_a":
            if requete.rattachee_a not in faux.transactions_service:
                contexte.abort(grpc.StatusCode.FAILED_PRECONDITION, "pas un create en cours")
            return pb.OuvrirTransactionReponse(transaction=requete.rattachee_a)
        return ouvrir_base(requete, contexte)

    def fermer(requete, contexte):
        if requete.contexte.transaction in faux.transactions_service:
            return pb.FermerTransactionReponse()  # la transaction du service reste au serveur
        return fermer_base(requete, contexte)

    faux._rpc_OuvrirTransaction = ouvrir
    faux._rpc_FermerTransaction = fermer


def _transaction_service(faux, identifiant):
    """Declare `identifiant` comme transaction d'un create en cours (ecriture permise)."""
    with faux._verrou:
        faux._transactions[identifiant] = {"session": 0, "mode": pb.MODE_ECRITURE, "base": None}
        faux.transactions_service.add(identifiant)
    return identifiant


def _bonjour(faux, composants, demande="THREADING", effectif="THREADING", delai_arret_ms=1000):
    """Reponse de `Bonjour` : composants a demarrer (paquet, composant, classe) et delais."""

    def bonjour(requete, contexte):
        reponse = pb.BonjourReponse(
            version_protocole=1, version_ncs_emulee="6.1.21",
            delai_nouvelle_session_ms=30000, delai_requete_ms=30000, delai_action_ms=30000,
            delai_arret_ms=delai_arret_ms, rappels_simultanes_max=8,
            taille_max_message=16 * 1024 * 1024, taille_max_ligne_journal=8192,
            modele_rappel_demande=pb.ModeleRappel.Value("MODELE_RAPPEL_" + demande),
            modele_rappel_effectif=pb.ModeleRappel.Value("MODELE_RAPPEL_" + effectif),
            delai_ouverture_flux_ms=10000, periode_surveillance_parent_ms=0)
        for paquet, composant, classe in composants:
            reponse.composants.add(paquet=paquet, composant=composant, classe=classe)
        return reponse

    faux._rpc_Bonjour = bonjour


def _create(faux, point, chemin, transaction, proprietes=(), traceparent=""):
    """Envoie une demande `create` sur le flux ; rend son `id_demande`."""
    return faux.envoyer_rappel(
        "create", contexte={"vm": faux.vm, "transaction": transaction, "traceparent": traceparent},
        point=point, chemin_service=chemin,
        proprietes=[{"nom": n, "valeur": v} for n, v in proprietes], delai_ms=5000)


def _modification(faux, phase, operation, point, chemin, transaction, proprietes=()):
    return faux.envoyer_rappel(
        "modification", contexte={"vm": faux.vm, "transaction": transaction, "traceparent": ""},
        phase="PHASE_" + phase, operation="OPERATION_" + operation, point=point,
        chemin_service=chemin, proprietes=[{"nom": n, "valeur": v} for n, v in proprietes],
        delai_ms=5000)


def _reponse(faux, id_demande, delai=DELAI):
    """Attend la reponse de la VM a la demande `id_demande` (dictionnaire de `ReponseRappel`)."""
    fin = time.monotonic() + delai
    with faux._cond:
        while True:
            for r in faux.reponses_rappels:
                if int(r.get("id_demande", 0)) == id_demande:
                    return r
            reste = fin - time.monotonic()
            if reste <= 0:
                raise AssertionError("aucune reponse a la demande %s en %s s" % (id_demande, delai))
            faux._cond.wait(reste)


def _proprietes(reponse):
    assert "succes" in reponse, reponse
    return [(p["nom"], p["valeur"]) for p in reponse["succes"].get("proprietes", [])]


def _attendre(condition, delai=DELAI, message="condition"):
    fin = time.monotonic() + delai
    while True:
        valeur = condition()
        if valeur:
            return valeur
        if time.monotonic() > fin:
            raise AssertionError("%s : rien en %s s" % (message, delai))
        time.sleep(0.02)


def _appels_avec_contexte(faux, depuis=0):
    """Couples (nom, champs) des appels recus depuis l'indice `depuis` qui portent un `Contexte`."""
    with faux._verrou:
        return [(n, c) for n, c in faux.appels[depuis:] if "contexte" in c]


def _chemins_du_pont():
    """Dossiers ou se trouvent `grpc` et `google.protobuf` (comme `ConfigPont::chemins_python_pont`)."""
    chemins = []
    for module, haut in ((grpc, "grpc"), (google.protobuf, "google")):
        p = Path(module.__file__).resolve()
        while p.name != haut:
            p = p.parent
        chemins.append(str(p.parent))
    chemins.append(site.getusersitepackages())
    return chemins


# ---------------------------------------------------------------------------------------------
# Mini paquet d'essai et VM dans un processus separe
# ---------------------------------------------------------------------------------------------

_ENTETE = '''\
import json as _json
import os as _os
import threading as _threading
import time as _time

import ncs
from ncs.application import Application, Service

_VERROU_TEMOIN = _threading.Lock()


def noter(genre, **champs):
    """Ecrit un evenement dans le fichier temoin du test."""
    champs["genre"] = genre
    champs["t"] = _time.monotonic()
    champs["fil"] = _threading.get_ident()
    ligne = _json.dumps(champs, default=repr) + "\\n"
    with _VERROU_TEMOIN:
        with open(_os.environ["NOS_TEST_SORTIE"], "a", encoding="utf-8") as f:
            f.write(ligne)


def couples(proplist):
    return [[a, b] for a, b in proplist]


def couples_bien_formes(proplist):
    return isinstance(proplist, list) and all(
        isinstance(p, tuple) and len(p) == 2 and isinstance(p[0], str) and isinstance(p[1], str)
        for p in proplist)

'''


class _Vm(object):
    """Une VM lancee dans un processus separe, avec son fichier temoin."""

    def __init__(self, faux, dossier, paquets):
        self.faux = faux
        self.dossier = Path(dossier)
        self.dossier.mkdir(parents=True, exist_ok=True)
        self.sortie = self.dossier / "temoin.jsonl"
        self.sortie.write_text("", encoding="utf-8")
        self.erreurs = self.dossier / "stderr.txt"
        chemins_paquets = []
        for nom, code in paquets.items():
            python = self.dossier / ("paquet-" + nom) / "python"
            (python / nom).mkdir(parents=True)
            (python / nom / "__init__.py").write_text("", encoding="utf-8")
            (python / nom / "main.py").write_text(_ENTETE + textwrap.dedent(code), encoding="utf-8")
            chemins_paquets.append(str(python))
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([RACINE_PYTHON] + _chemins_du_pont() + chemins_paquets)
        env["NOS_TEST_SORTIE"] = str(self.sortie)
        env["PYTHONUNBUFFERED"] = "1"
        self._flux_erreurs = open(self.erreurs, "wb")
        self.processus = subprocess.Popen(
            [sys.executable, "-s", "-B", "-c", "import ncs.application as a; a._demarrer_vm()"],
            env=env, stdin=subprocess.DEVNULL, stdout=self._flux_erreurs, stderr=self._flux_erreurs,
            cwd=str(self.dossier))

    def stderr(self):
        try:
            return self.erreurs.read_text(encoding="utf-8", errors="replace")[-4000:]
        except OSError:
            return ""

    def evenements(self, genre=None):
        texte = self.sortie.read_text(encoding="utf-8")
        lignes = [json.loads(l) for l in texte.split("\n")[:-1] if l.strip()]
        return [e for e in lignes if genre is None or e["genre"] == genre]

    def attendre(self, genre, nombre=1, delai=DELAI):
        """Attend `nombre` evenements `genre` ; rend la liste ; sinon echec avec la sortie de la VM."""
        fin = time.monotonic() + delai
        while True:
            trouves = self.evenements(genre)
            if len(trouves) >= nombre:
                return trouves
            if time.monotonic() > fin or (self.processus.poll() is not None and not trouves):
                raise AssertionError("evenement %r attendu %d fois, vu %d fois (code %r)\n%s" % (
                    genre, nombre, len(trouves), self.processus.poll(), self.stderr()))
            time.sleep(0.02)

    def pret(self, nombre_composants=1, delai=DELAI):
        """Attend le flux `Rappels` ouvert et l'etat de chaque composant signale."""
        def vivante_et(condition):
            def verifier():
                if self.processus.poll() is not None:
                    raise AssertionError("la VM est sortie avant d'etre prete")
                return condition()
            return verifier

        try:
            _attendre(vivante_et(lambda: "Rappels" in self.faux.noms()), delai, "ouverture du flux Rappels")
            _attendre(vivante_et(lambda: self.faux.compter("EtatComposant") >= nombre_composants), delai,
                      "EtatComposant")
        except AssertionError as erreur:
            raise AssertionError("%s (code %r)\n%s" % (erreur, self.processus.poll(), self.stderr()))

    def fin(self, delai):
        return self.processus.wait(delai)

    def tuer(self):
        if self.processus.poll() is None:
            self.processus.kill()
            self.processus.wait(5)
        self._flux_erreurs.close()


@pytest.fixture
def lancer_vm(environnement_pont, tmp_path):
    """Fabrique : `lancer_vm({nom: code de main.py}, composants, **options de Bonjour)` -> `_Vm`."""
    faux = environnement_pont
    _preparer(faux)
    vms = []

    def lancer(paquets, composants, **options):
        _bonjour(faux, composants, **options)
        vm = _Vm(faux, tmp_path / ("vm%d" % len(vms)), paquets)
        vms.append(vm)
        return vm

    yield lancer
    for vm in vms:
        vm.tuer()


def _evaluer_litteral_xpath(texte):
    """Evalue un litteral de chaine XPath ('..', "..") ou un `concat()` de litteraux ; rend la chaine."""
    texte = texte.strip()
    concat = texte.startswith("concat(") and texte.endswith(")")
    corps = texte[len("concat("):-1] if concat else texte
    morceaux = []
    i = 0
    while True:
        while i < len(corps) and corps[i] in " \t":
            i += 1
        assert i < len(corps) and corps[i] in "'\"", "litteral XPath mal forme : %r" % texte
        guillemet = corps[i]
        j = corps.index(guillemet, i + 1)
        morceaux.append(corps[i + 1:j])
        i = j + 1
        while i < len(corps) and corps[i] in " \t":
            i += 1
        if i >= len(corps):
            break
        assert concat and corps[i] == ",", "litteral XPath mal forme : %r" % texte
        i += 1
    assert (len(morceaux) >= 2) if concat else (len(morceaux) == 1), texte
    return "".join(morceaux)


# ---------------------------------------------------------------------------------------------
# Demarrage de la VM, composants, enregistrement
# ---------------------------------------------------------------------------------------------

# exigence: NSO-PYAPI-VM-04, NSO-PYAPI-VM-07, NSO-PYAPI-APPLICATION-01
def test_demarrer_vm_importe_et_instancie_la_classe(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        noter("import", jeton_visible="NOS_PONT_JETON" in _os.environ)


        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                pass


        class Main(Application):
            def __new__(cls, *args, **kwds):
                noter("instance")
                return super().__new__(cls)

            def setup(self):
                noter("setup", app=isinstance(self, ncs.application.Application),
                      est_un_fil=isinstance(self, _threading.Thread), ident=id(self))
                self.register_service("pt-demarrage", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()

    assert faux_serveur.noms()[0] == "Bonjour"
    bonjour = faux_serveur.champs("Bonjour")[0]
    assert bonjour["version_protocole"] == 1
    assert bonjour["vm"] == faux_serveur.vm
    imports = vm.attendre("import")
    assert len(imports) == 1
    assert imports[0]["jeton_visible"] is False  # jeton retire avant l'import du code du paquet
    assert len(vm.evenements("instance")) == 1
    setups = vm.evenements("setup")
    assert len(setups) == 1
    assert setups[0]["app"] is True and setups[0]["est_un_fil"] is True

    noms = faux_serveur.noms()
    enregistrements = faux_serveur.champs("EnregistrerPoint")
    assert [e["point"] for e in enregistrements] == ["pt-demarrage"]
    assert enregistrements[0]["contexte"]["vm"] == faux_serveur.vm
    etats = faux_serveur.champs("EtatComposant")
    assert len(etats) == 1
    assert etats[0]["statut"] == "STATUT_COMPOSANT_DEMARRE"
    assert (etats[0]["paquet"], etats[0]["composant"], etats[0]["classe"]) == (
        "p-essai", "principal", "essai.main.Main")
    assert noms.index("EnregistrerPoint") < noms.index("EtatComposant")
    ouverture = faux_serveur.champs("Rappels")[0]
    assert ouverture == {"ouverture": {"vm": faux_serveur.vm}}
    assert vm.processus.poll() is None


# exigence: NSO-PYAPI-APPLICATION-04, NSO-PYAPI-APPLICATION-09
def test_register_service_et_init_args(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class MonService(Service):
            def init(self, init_args):
                noter("init", init_args=init_args, ident=id(self))

            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create", ident=id(self))


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", MonService)
                noter("apres-pt-1")
                self.register_service("pt-2", MonService, "arg")
                noter("apres-pt-2")
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()

    points = faux_serveur.champs("EnregistrerPoint")
    assert sorted(p["point"] for p in points) == ["pt-1", "pt-2"]
    for p in points:
        assert "MonService" in p["classe"]
        assert p["pre_modification"] is False and p["post_modification"] is False
    assert faux_serveur.champs("EtatComposant")[0]["statut"] == "STATUT_COMPOSANT_DEMARRE"

    inits = vm.evenements("init")
    avec_arg = [e for e in inits if e["init_args"] == "arg"]
    assert len(avec_arg) == 1
    assert all(e["init_args"] in (None, "arg") for e in inits)
    assert len(inits) <= 2
    # init('arg') a la construction, pendant register_service('pt-2', ...).
    apres1 = vm.evenements("apres-pt-1")[0]["t"]
    apres2 = vm.evenements("apres-pt-2")[0]["t"]
    assert apres1 <= avec_arg[0]["t"] <= apres2

    t2 = _transaction_service(faux_serveur, 900021)
    t1 = _transaction_service(faux_serveur, 900022)
    r2 = _reponse(faux_serveur, _create(faux_serveur, "pt-2", "/sv:svc{a}", t2))
    r1 = _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{b}", t1))
    assert "succes" in r2 and "succes" in r1
    creates = vm.attendre("create", 2)
    assert creates[0]["ident"] == avec_arg[0]["ident"]  # meme instance que celle initialisee
    assert creates[1]["ident"] != creates[0]["ident"]  # une instance par point


# exigence: NSO-PYAPI-APPLICATION-02, NSO-PYAPI-APPLICATION-03
def test_setup_leve_une_exception_teardown_aussitot(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create")


        class Casse(Application):
            def setup(self):
                noter("setup-casse")
                raise RuntimeError("panne-setup")

            def teardown(self):
                noter("teardown-casse")


        class Sain(Application):
            def setup(self):
                self.register_service("pt-sain", S)
                noter("setup-sain")

            def teardown(self):
                noter("teardown-sain")
    """}, [("p-essai", "casse", "essai.main.Casse"), ("p-essai", "sain", "essai.main.Sain")])
    vm.pret(2)

    assert len(vm.attendre("teardown-casse")) == 1
    etats = {e["composant"]: e for e in faux_serveur.champs("EtatComposant")}
    echec = etats["casse"]
    assert echec["statut"] == "STATUT_COMPOSANT_EN_ECHEC"
    assert echec["classe"] == "essai.main.Casse"
    assert "RuntimeError" in echec["derniere_erreur"]["classe"]
    assert "panne-setup" in echec["derniere_erreur"]["message"]
    assert "panne-setup" in echec["derniere_erreur"]["trace"]
    assert etats["sain"]["statut"] == "STATUT_COMPOSANT_DEMARRE"
    assert [p["point"] for p in faux_serveur.champs("EnregistrerPoint")] == ["pt-sain"]

    # La VM reste vivante et sert l'autre composant.
    t = _transaction_service(faux_serveur, 900031)
    assert "succes" in _reponse(faux_serveur, _create(faux_serveur, "pt-sain", "/sv:svc{a}", t))
    assert len(vm.attendre("create")) == 1
    assert len(vm.evenements("teardown-casse")) == 1
    assert vm.evenements("teardown-sain") == []
    assert vm.processus.poll() is None


# ---------------------------------------------------------------------------------------------
# Rappels de service
# ---------------------------------------------------------------------------------------------

_SERVICE_OBSERVATEUR = """
    class S(Service):
        @Service.create
        def cb_create(self, tctx, root, service, proplist):
            noter("create", tctx=tctx is not None,
                  root=isinstance(root, ncs.maagic.Root),
                  service=isinstance(service, ncs.maagic.Node) and not isinstance(service, ncs.maagic.Root),
                  th_root=ncs.maagic.get_trans(root).th, th_service=ncs.maagic.get_trans(service).th,
                  chemin=str(ncs.maagic.get_node_path(service)), nom=str(service.name),
                  equipement=str(root.svc[str(service.name)].device),
                  proplist=couples(proplist), formes=couples_bien_formes(proplist))


    class Main(Application):
        def setup(self):
            self.register_service("pt-1", S)
"""


# exigence: NSO-PYAPI-CBCREATE-01, NSO-SERVICE-MAPPING-07
def test_create_recoit_tctx_root_service_proplist(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": _SERVICE_OBSERVATEUR}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    t = _transaction_service(faux_serveur, 900041)
    debut = len(faux_serveur.appels)
    r = _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{a}", t,
                                       [("k1", "v1"), ("k2", "v 2")]))
    assert "succes" in r, r
    e = vm.attendre("create")[0]
    assert e["tctx"] is True
    assert e["root"] is True and e["service"] is True
    assert e["th_root"] == t and e["th_service"] == t
    assert _canon(e["chemin"]) == _canon("/sv:svc{a}")
    assert e["nom"] == "a" and e["equipement"] == "pe1"
    assert e["proplist"] == [["k1", "v1"], ["k2", "v 2"]]
    assert e["formes"] is True
    # Les lectures sont faites dans la transaction du service.
    lectures = [c for c in faux_serveur.champs("Lire", debut)]
    assert {_canon(c["chemin"]) for c in lectures} >= {_canon("/sv:svc{a}/name"), _canon("/sv:svc{a}/device")}
    assert all(c["contexte"]["transaction"] == t for c in lectures)
    assert all(c["contexte"]["vm"] == faux_serveur.vm for c in lectures)
    assert "OuvrirSession" not in faux_serveur.noms(debut)


# exigence: NSO-PYAPI-CBCREATE-02, NSO-SERVICE-MAPPING-12
def test_create_rend_une_proplist_modifiee(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create", proplist=couples(proplist))
                passages = dict(proplist).get("passages", "0")
                nouvelle = [p for p in proplist if p[0] != "passages"]
                nouvelle.append(("passages", str(int(passages) + 1)))
                return nouvelle


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    t1 = _transaction_service(faux_serveur, 900051)
    r1 = _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{a}", t1, [("garde", "x y")]))
    assert _proprietes(r1) == [("garde", "x y"), ("passages", "1")]

    # Le serveur garde la liste et la redonne au create suivant du meme service.
    t2 = _transaction_service(faux_serveur, 900052)
    r2 = _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{a}", t2, _proprietes(r1)))
    assert _proprietes(r2) == [("garde", "x y"), ("passages", "2")]
    vus = [e["proplist"] for e in vm.attendre("create", 2)]
    assert vus == [[["garde", "x y"]], [["garde", "x y"], ["passages", "1"]]]


# exigence: NSO-PYAPI-CBCREATE-02
def test_create_sans_retour_conserve_la_proplist(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create", n=len(proplist))


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    entree = [("a", "1"), ("b", ""), ("c", "x'y\"z")]
    t1 = _transaction_service(faux_serveur, 900061)
    assert _proprietes(_reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{a}", t1, entree))) == entree
    t2 = _transaction_service(faux_serveur, 900062)
    assert _proprietes(_reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{b}", t2))) == []
    assert [e["n"] for e in vm.attendre("create", 2)] == [3, 0]


# exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-REFCOUNT-02
def test_create_ecrit_dans_la_transaction_du_service(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                service.vlan = 42
                dev = root.devices.device[service.device]
                dev.config.sys.hostname = "h-" + str(service.name)
                dev.config.sys.iface.create("ge-" + str(service.name))
                noter("create")


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    t = _transaction_service(faux_serveur, 900071)
    debut = len(faux_serveur.appels)
    assert "succes" in _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{a}", t))

    ecritures = {(_canon(c["chemin"]), c["valeur"]): c for c in faux_serveur.champs("Ecrire", debut)}
    assert set(ecritures) == {(_canon("/sv:svc{a}/vlan"), "42"),
                              (_canon("/ncs:devices/device{pe1}/config/ex:sys/hostname"), "h-a")}
    creations = faux_serveur.champs("Creer", debut)
    assert [_canon(c["chemin"]) for c in creations] == [
        _canon("/ncs:devices/device{pe1}/config/ex:sys/iface{ge-a}")]
    # Toutes les ecritures dans la transaction du service (le serveur en deduit « partage »).
    for c in list(ecritures.values()) + creations:
        assert c["contexte"]["transaction"] == t
    assert faux_serveur.donnees.get("/sv:svc{a}/vlan") == "42"
    assert "/ncs:devices/device{pe1}/config/ex:sys/iface{ge-a}" in faux_serveur.donnees
    # Jamais de nouvelle session ni de nouvelle transaction sur une base.
    noms = faux_serveur.noms(debut)
    assert "OuvrirSession" not in noms
    for o in faux_serveur.champs("OuvrirTransaction", debut):
        assert o.get("rattachee_a") == t and "base" not in o
    assert "Appliquer" not in noms and "Valider" not in noms


# exigence: BRIEF-PROD-1, NSO-PYAPI-VM-06
def test_create_leve_une_exception_la_vm_continue(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                if str(service.name) == "bad":
                    raise ValueError("x")
                if str(service.name) == "b":
                    raise KeyError("cle-absente")
                noter("create-ok")
                return [("ok", "1")]


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    r = _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{bad}", _transaction_service(faux_serveur, 900081)))
    assert "erreur" in r and "succes" not in r, r
    erreur = r["erreur"]
    assert erreur["code"] == "CODE_ERREUR_EXCEPTION"
    assert erreur["classe"].rsplit(".", 1)[-1] == "ValueError"
    assert erreur["message"] == "x"
    assert "ValueError" in erreur["trace"] and "cb_create" in erreur["trace"]

    r2 = _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{b}", _transaction_service(faux_serveur, 900082)))
    assert r2["erreur"]["classe"].rsplit(".", 1)[-1] == "KeyError"

    # La boucle de service continue : le rappel suivant est servi normalement.
    r3 = _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{a}", _transaction_service(faux_serveur, 900083)))
    assert _proprietes(r3) == [("ok", "1")]
    assert len(vm.attendre("create-ok")) == 1
    assert vm.processus.poll() is None


# exigence: NSO-PYAPI-CBCREATE-03, NSO-SERVICE-MAPPING-09
def test_pre_et_post_modification(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create")

            @Service.pre_modification
            def cb_pre_modification(self, tctx, op, kp, root, proplist):
                noter("pre", op=op, kp=str(kp), root=isinstance(root, ncs.maagic.Root),
                      th=ncs.maagic.get_trans(root).th, nom=str(root.svc["a"].name),
                      proplist=couples(proplist), formes=couples_bien_formes(proplist))
                return proplist + [("pre", str(op))]

            @Service.post_modification
            def cb_post_modification(self, tctx, op, kp, root, proplist):
                noter("post", op=op, kp=str(kp), root=isinstance(root, ncs.maagic.Root),
                      th=ncs.maagic.get_trans(root).th, proplist=couples(proplist))
                return proplist + [("post", str(op))]


        class Main(Application):
            def setup(self):
                self.register_service("pt-mod", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    point = faux_serveur.champs("EnregistrerPoint")[0]
    assert point["point"] == "pt-mod"
    assert point["pre_modification"] is True and point["post_modification"] is True

    attendu_op = {"CREATION": 0, "MODIFICATION": 1, "SUPPRESSION": 2}
    numero = 900090
    for operation, op in attendu_op.items():
        for phase, genre in (("PRE_MODIFICATION", "pre"), ("POST_MODIFICATION", "post")):
            numero += 1
            t = _transaction_service(faux_serveur, numero)
            r = _reponse(faux_serveur, _modification(faux_serveur, phase, operation, "pt-mod",
                                                     "/sv:svc{a}", t, [("k", "v")]))
            assert _proprietes(r) == [("k", "v"), (genre, str(op))], (operation, phase, r)
            e = vm.evenements(genre)[-1]
            assert e["op"] == op
            assert _canon(e["kp"]) == _canon("/sv:svc{a}")
            assert e["root"] is True and e["th"] == t
            assert e["proplist"] == [["k", "v"]]
    assert len(vm.evenements("pre")) == 3 and len(vm.evenements("post")) == 3
    assert all(e["nom"] == "a" and e["formes"] is True for e in vm.evenements("pre"))
    assert vm.evenements("create") == []


# ---------------------------------------------------------------------------------------------
# Templates et variables
# ---------------------------------------------------------------------------------------------

# exigence: NSO-PYAPI-TEMPLATE-01, NSO-PYAPI-TEMPLATE-02, NSO-TEMPLATE-API-04, NSO-TEMPLATE-VALEUR-10
def test_template_apply_envoie_nom_variables_contexte(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        import ncs.template


        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                variables = ncs.template.Variables()
                variables.add("VLAN", 10)
                variables.add("NOM", "o'k")
                modele = ncs.template.Template(service)
                modele.apply("mon-template", variables)
                modele.apply("sans-variables")
                ncs.template.Template(root.devices.device["pe1"]).apply("tpl-equipement", variables)
                noter("create")


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    t = _transaction_service(faux_serveur, 900101)
    debut = len(faux_serveur.appels)
    assert "succes" in _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{a}", t))

    appliques = faux_serveur.champs("AppliquerTemplate", debut)
    assert [a["nom"] for a in appliques] == ["mon-template", "sans-variables", "tpl-equipement"]
    variables = [{"nom": "VLAN", "valeur": "'10'"}, {"nom": "NOM", "valeur": "\"o'k\""}]
    assert appliques[0]["variables"] == variables
    assert appliques[1]["variables"] == []
    assert appliques[2]["variables"] == variables
    assert _canon(appliques[0]["chemin_contexte"]) == _canon("/sv:svc{a}")
    assert _canon(appliques[1]["chemin_contexte"]) == _canon("/sv:svc{a}")
    assert _canon(appliques[2]["chemin_contexte"]) == _canon("/ncs:devices/device{pe1}")
    for a in appliques:
        assert a["contexte"]["transaction"] == t
        assert a["drapeaux"] == 0


# exigence: NSO-PYAPI-TEMPLATE-01
def test_template_avec_transaction_exige_le_chemin(faux_serveur, environnement_pont):
    _preparer(faux_serveur)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        debut = len(faux_serveur.appels)
        ncs.template.Template(t, "/sv:svc{b}").apply("tpl-a")
        appliques = faux_serveur.champs("AppliquerTemplate", debut)
        assert len(appliques) == 1
        assert appliques[0]["nom"] == "tpl-a"
        assert _canon(appliques[0]["chemin_contexte"]) == _canon("/sv:svc{b}")
        assert appliques[0]["contexte"]["transaction"] == t.th

        # Sans chemin avec une transaction : refuse, rien n'est envoye.
        with pytest.raises((ncs.maagic.Error, ValueError, TypeError)):
            ncs.template.Template(t).apply("tpl-b")
        # Le noeud racine est refuse.
        root = ncs.maagic.get_root(t)
        with pytest.raises((ncs.maagic.Error, ValueError, TypeError)):
            ncs.template.Template(root).apply("tpl-c")
        assert len(faux_serveur.champs("AppliquerTemplate", debut)) == 1

        # Tout autre noeud adosse a la transaction : son chemin est le contexte.
        ncs.template.Template(root.svc["a"]).apply("tpl-d")
        dernier = faux_serveur.champs("AppliquerTemplate", debut)[-1]
        assert dernier["nom"] == "tpl-d"
        assert _canon(dernier["chemin_contexte"]) == _canon("/sv:svc{a}")
        assert dernier["contexte"]["transaction"] == t.th


# exigence: NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-04
def test_variables_add_regles_de_guillemets():
    v = ncs.template.Variables()
    v.add("SIMPLE", "abc def")
    v.add("APOS", "it's")
    v.add("DOUBLE", 'say "hi"')
    v.add("LES-DEUX", "A'B\"C")
    v.add("PIEGE", "'\"'\"")
    v.add("VIDE", "")
    v.add("ENTIER", 42)
    v.add("NEGATIF", -7)
    v.add("VRAI", True)
    v.add("FAUX", False)
    couples = [tuple(x) for x in v]
    assert [c[0] for c in couples] == ["SIMPLE", "APOS", "DOUBLE", "LES-DEUX", "PIEGE", "VIDE",
                                       "ENTIER", "NEGATIF", "VRAI", "FAUX"]
    valeurs = dict(couples)
    assert valeurs["SIMPLE"] == "'abc def'"
    assert valeurs["APOS"] == '"it\'s"'
    assert valeurs["DOUBLE"] == "'say \"hi\"'"
    assert valeurs["VIDE"] == "''"
    assert valeurs["ENTIER"] == "'42'"
    assert valeurs["NEGATIF"] == "'-7'"
    assert valeurs["VRAI"] in ("'true'", "'True'")
    assert valeurs["FAUX"] in ("'false'", "'False'")
    for nom, origine in (("LES-DEUX", "A'B\"C"), ("PIEGE", "'\"'\"")):
        assert valeurs[nom].startswith("concat(")
        assert _evaluer_litteral_xpath(valeurs[nom]) == origine
    for nom in ("SIMPLE", "APOS", "DOUBLE", "VIDE", "ENTIER"):
        assert _evaluer_litteral_xpath(valeurs[nom]) == {
            "SIMPLE": "abc def", "APOS": "it's", "DOUBLE": 'say "hi"', "VIDE": "", "ENTIER": "42"}[nom]


# exigence: NSO-PYAPI-TEMPLATE-05
def test_variables_add_plain(faux_serveur, environnement_pont):
    v = ncs.template.Variables()
    v.add_plain("BRUT", "a'b\"c")
    v.add_plain("EXPR", "concat('x', \"y\")")
    v.add_plain("CITE", "'deja'")
    assert [tuple(x) for x in v] == [("BRUT", "a'b\"c"), ("EXPR", "concat('x', \"y\")"), ("CITE", "'deja'")]

    _preparer(faux_serveur)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        debut = len(faux_serveur.appels)
        ncs.template.Template(t, "/sv:svc{a}").apply("tpl-brut", v)
        appliques = faux_serveur.champs("AppliquerTemplate", debut)
    assert appliques[0]["variables"] == [
        {"nom": "BRUT", "valeur": "a'b\"c"}, {"nom": "EXPR", "valeur": "concat('x', \"y\")"},
        {"nom": "CITE", "valeur": "'deja'"}]


# exigence: NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-05, NSO-PYAPI-TEMPLATE-06
def test_variables_init_et_comportement_de_liste(faux_serveur, environnement_pont):
    assert len(ncs.template.Variables()) == 0
    assert len(ncs.template.Variables(None)) == 0
    initiale = ncs.template.Variables([("A", 1), ("B", "x")])
    assert isinstance(initiale, list)
    assert len(initiale) == 2
    assert [tuple(x)[0] for x in initiale] == ["A", "B"]
    depuis_generateur = ncs.template.Variables((n, "'v'") for n in ("G1", "G2", "G3"))
    assert [tuple(x) for x in depuis_generateur] == [("G1", "'v'"), ("G2", "'v'"), ("G3", "'v'")]

    v = ncs.template.Variables()
    v.add("M", "m")
    v.append(("Z", "'z'"))
    v.extend([("C", "'c'"), ("D", "'d'")])
    v.insert(0, ("A", "'a'"))
    assert v.pop() == ("D", "'d'")
    assert [tuple(x)[0] for x in v] == ["A", "M", "Z", "C"]
    v.sort()
    assert [tuple(x)[0] for x in v] == ["A", "C", "M", "Z"]
    assert len(v) == 4
    assert [n for n, _ in v] == ["A", "C", "M", "Z"]

    _preparer(faux_serveur)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        debut = len(faux_serveur.appels)
        ncs.template.Template(t, "/sv:svc{a}").apply("tpl-ordre", v)
        envoyees = faux_serveur.champs("AppliquerTemplate", debut)[0]["variables"]
    assert envoyees == [{"nom": "A", "valeur": "'a'"}, {"nom": "C", "valeur": "'c'"},
                        {"nom": "M", "valeur": "'m'"}, {"nom": "Z", "valeur": "'z'"}]


# ---------------------------------------------------------------------------------------------
# Journal, arret, assistants
# ---------------------------------------------------------------------------------------------

# exigence: NSO-PYAPI-APPLICATION-11, NSO-PYAPI-LOG-01, NSO-PYAPI-LOG-05
def test_log_niveaux_envoyes_au_serveur(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                self.log.info("ligne-create ", 7)
                noter("create")


        class Main(Application):
            def setup(self):
                noter("setup", log=isinstance(self.log, ncs.log.Log))
                self.log.debug("ligne-debug")
                self.log.info("ligne-info")
                self.log.warning("ligne-warning")
                self.log.error("ligne-error")
                self.log.critical("ligne-critical")
                try:
                    raise ValueError("cause-exception")
                except ValueError:
                    self.log.exception("ligne-exception")
                self.debug("app-debug")
                self.info("app-info")
                self.warning("app-warning")
                self.error("app-error")
                self.critical("app-critical")
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    assert vm.evenements("setup")[0]["log"] is True
    assert "succes" in _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{a}",
                                                      _transaction_service(faux_serveur, 900111)))
    attendues = {
        "ligne-info": "NIVEAU_INFO", "ligne-warning": "NIVEAU_AVERTISSEMENT",
        "ligne-error": "NIVEAU_ERREUR", "ligne-critical": "NIVEAU_CRITIQUE",
        "ligne-exception": "NIVEAU_ERREUR", "app-info": "NIVEAU_INFO",
        "app-warning": "NIVEAU_AVERTISSEMENT", "app-error": "NIVEAU_ERREUR",
        "app-critical": "NIVEAU_CRITIQUE", "ligne-create 7": "NIVEAU_INFO",
    }

    def lignes():
        return faux_serveur.champs("Journal")

    _attendre(lambda: all(any(texte in j["message"] for j in lignes()) for texte in attendues),
              message="lignes de journal")
    for texte, niveau in attendues.items():
        trouvees = [j for j in lignes() if texte in j["message"]]
        assert len(trouvees) == 1, (texte, trouvees)
        assert trouvees[0]["niveau"] == niveau, (texte, trouvees[0])
        assert trouvees[0]["contexte"]["vm"] == faux_serveur.vm
        assert trouvees[0]["composant"] != ""
    # Niveau par defaut : info ; les lignes de debug ne partent pas.
    assert not any("debug" in j["message"] for j in lignes())


# exigence: NSO-PYAPI-APPLICATION-03, NSO-PYAPI-VM-07
def test_arreter_appelle_teardown_et_sort_proprement(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class Main(Application):
            def setup(self):
                noter("setup")

            def teardown(self):
                noter("teardown")
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    assert vm.evenements("teardown") == []
    depart = time.monotonic()
    faux_serveur.envoyer_rappel("arret", delai_ms=1000)
    code = vm.fin(DELAI)
    duree = time.monotonic() - depart
    assert code == 0, vm.stderr()
    assert duree < ncs.application.Application.APP_WORKER_STOP_TIMEOUT_S + 2.5
    teardowns = vm.evenements("teardown")
    assert len(teardowns) == 1
    assert teardowns[0]["t"] >= depart


# exigence: NSO-PYAPI-APPLICATION-08
def test_get_device_et_get_ned_id(faux_serveur, environnement_pont):
    _preparer(faux_serveur)
    with ncs.maapi.single_write_trans("admin", "python") as t:
        root = ncs.maagic.get_root(t)
        pe1 = ncs.application.get_device(root, "pe1")
        assert isinstance(pe1, ncs.maagic.Node)
        assert _canon(ncs.maagic.get_node_path(pe1)) == _canon("/ncs:devices/device{pe1}")
        assert str(pe1.name) == "pe1"
        ned = ncs.application.get_ned_id(pe1)
        assert isinstance(ned, str) and ned == "exned-1.0:exned-1.0"

        # Depuis une transaction, puis depuis un noeud quelconque adosse a la transaction.
        pe2 = ncs.application.get_device(t, "pe2")
        assert _canon(ncs.maagic.get_node_path(pe2)) == _canon("/ncs:devices/device{pe2}")
        assert ncs.application.get_ned_id(pe2) == "exnc-2.1:exnc-2.1"
        pe3 = ncs.application.get_device(root.svc["a"], "pe3")
        assert _canon(ncs.maagic.get_node_path(pe3)) == _canon("/ncs:devices/device{pe3}")
        assert ncs.application.get_ned_id(pe3) is None  # equipement sans ned-id

        with pytest.raises((KeyError, ncs.maagic.Error)):
            ncs.application.get_device(root, "inconnu")
        lectures = faux_serveur.champs("Lire")
        assert all(c["contexte"]["transaction"] == t.th for c in lectures)


# exigence: BRIEF-PROD-7
def test_import_ncs_expose_les_sous_modules(tmp_path):
    script = textwrap.dedent("""
        import sys
        import ncs
        assert "grpc" not in sys.modules, "import ncs ne doit pas charger grpc"
        for nom in ("maapi", "maagic", "application", "template", "log"):
            module = getattr(ncs, nom)
            assert module is sys.modules["ncs." + nom], nom
        assert ncs.__nos_compat__ == {"api": "1", "ncs": "6.1.21"}


        class S(ncs.application.Service):
            @ncs.application.Service.create
            def cb_create(self, tctx, root, service, proplist):
                return proplist

            @ncs.application.Service.pre_modification
            def cb_pre_modification(self, tctx, op, kp, root, proplist):
                return proplist

            @ncs.application.Service.post_modification
            def cb_post_modification(self, tctx, op, kp, root, proplist):
                return proplist


        class A(ncs.application.Application):
            def setup(self):
                self.register_service("p", S)


        assert callable(S.cb_create) and callable(S.cb_pre_modification)
        assert issubclass(A, ncs.application.Application)
        v = ncs.template.Variables([("A", "'a'")])
        v.add("B", "b")
        assert [tuple(x) for x in v] == [("A", "'a'"), ("B", "'b'")]
        recu = []


        class Objet(object):
            def info(self, message):
                recu.append(message)


        ncs.log.Log(Objet()).info("x", 1)
        assert recu == ["x1"], recu
        print("import-ok")
    """)
    env = {k: v for k, v in os.environ.items() if not k.startswith("NOS_")}
    env["PYTHONPATH"] = os.pathsep.join([RACINE_PYTHON] + _chemins_du_pont())
    resultat = subprocess.run([sys.executable, "-s", "-B", "-c", script], env=env, cwd=str(tmp_path),
                              capture_output=True, text=True, timeout=30)
    assert resultat.returncode == 0, resultat.stderr[-3000:]
    assert resultat.stdout.strip() == "import-ok"


# exigence: BRIEF-JUR-4
def test_nano_service_action_validation_non_pris_en_charge(faux_serveur, lancer_vm):
    for appel, nom in ((lambda: ncs.application.NanoService(), "NanoService"),
                       (lambda: ncs.application.PlanComponent(), "PlanComponent"),
                       (lambda: ncs.dp.Action(), "Action"),
                       (lambda: ncs.cdb.Subscriber(), "Subscriber")):
        with pytest.raises(NotImplementedError) as erreur:
            appel()
        assert nom in str(erreur.value)
        assert str(erreur.value).endswith(SUFFIXE)

    vm = lancer_vm({"essai": """
        import ncs.dp


        class Nano(ncs.application.NanoService):
            @ncs.application.NanoService.create
            def cb_nano_create(self, *args):
                pass


        class Act(ncs.dp.Action):
            @ncs.dp.Action.action
            def cb_action(self, *args):
                pass


        class Main(Application):
            def setup(self):
                for nom, appel in (
                        ("register_nano_service", lambda: self.register_nano_service("pn", "ct", "st", Nano)),
                        ("register_action", lambda: self.register_action("pa", Act)),
                        ("register_validation", lambda: self.register_validation("pv", object))):
                    try:
                        appel()
                        noter("refus", nom=nom, classe=None, message="")
                    except Exception as e:
                        noter("refus", nom=nom, classe=type(e).__name__, message=str(e))
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    refus = {e["nom"]: e for e in vm.attendre("refus", 3)}
    assert sorted(refus) == ["register_action", "register_nano_service", "register_validation"]
    for nom, e in refus.items():
        assert e["classe"] == "NotImplementedError", e
        assert nom in e["message"] and e["message"].endswith(SUFFIXE), e
    assert faux_serveur.champs("EnregistrerPoint") == []
    assert faux_serveur.champs("EtatComposant")[0]["statut"] == "STATUT_COMPOSANT_DEMARRE"


# exigence: NSO-PYAPI-VM-05
def test_deux_create_en_parallele_deux_transactions(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        _BARRIERE = _threading.Barrier(2, timeout=4)


        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                nom = str(service.name)
                _BARRIERE.wait()  # les deux rappels sont en cours en meme temps
                service.vlan = 100 if nom == "a" else 200
                _BARRIERE.wait()
                noter("create", nom=nom, th=ncs.maagic.get_trans(root).th)
                return [("instance", nom)]


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    ta = _transaction_service(faux_serveur, 900131)
    tb = _transaction_service(faux_serveur, 900132)
    debut = len(faux_serveur.appels)
    ida = _create(faux_serveur, "pt-1", "/sv:svc{a}", ta)
    idb = _create(faux_serveur, "pt-1", "/sv:svc{b}", tb)
    ra = _reponse(faux_serveur, ida)
    rb = _reponse(faux_serveur, idb)
    assert _proprietes(ra) == [("instance", "a")], ra
    assert _proprietes(rb) == [("instance", "b")], rb
    vus = {e["nom"]: e["th"] for e in vm.attendre("create", 2)}
    assert vus == {"a": ta, "b": tb}
    ecritures = {_canon(c["chemin"]): (c["valeur"], c["contexte"]["transaction"])
                 for c in faux_serveur.champs("Ecrire", debut)}
    assert ecritures == {_canon("/sv:svc{a}/vlan"): ("100", ta), _canon("/sv:svc{b}/vlan"): ("200", tb)}


# exigence: NSO-PYAPI-LOG-02, NSO-PYAPI-LOG-03
def test_ncs_log_enveloppe_et_fatal():
    class Objet(object):
        def __init__(self):
            self.recu = []

        def _noter(self, niveau, message, *reste):
            self.recu.append((niveau, message))

        def debug(self, message, *reste):
            self._noter("debug", message)

        def info(self, message, *reste):
            self._noter("info", message)

        def warning(self, message, *reste):
            self._noter("warning", message)

        def error(self, message, *reste):
            self._noter("error", message)

        def critical(self, message, *reste):
            self._noter("critical", message)

    objet = Objet()
    log = ncs.log.Log(objet)
    log.info("got ", 3, " values from ", "foo")
    log.debug("d", 1.5)
    log.warning("w")
    log.error("e", None)
    log.critical("c")
    log.fatal("f-", 9)
    assert objet.recu == [("info", "got 3 values from foo"), ("debug", "d1.5"), ("warning", "w"),
                          ("error", "eNone"), ("critical", "c"), ("critical", "f-9")]

    objet.recu = []
    try:
        raise ValueError("cause-boom")
    except ValueError:
        log.exception("echec ", 2)
    assert len(objet.recu) == 1
    niveau, message = objet.recu[0]
    assert niveau in ("error", "critical")
    assert "echec 2" in message and "cause-boom" in message

    autre = Objet()
    horodate = ncs.log.Log(autre, add_timestamp=True)
    horodate.info("msg-", 1)
    assert len(autre.recu) == 1
    niveau, message = autre.recu[0]
    assert niveau == "info"
    assert message.endswith("msg-1") and message != "msg-1"
    assert re.search(r"\d{2}:\d{2}", message[:-len("msg-1")])


# exigence: NSO-PYAPI-DELAI-04
def test_app_worker_stop_timeout_vaut_une_seconde(faux_serveur, lancer_vm):
    assert ncs.application.Application.APP_WORKER_STOP_TIMEOUT_S == 1
    vm = lancer_vm({"essai": """
        class Main(Application):
            def setup(self):
                noter("setup", delai=self.APP_WORKER_STOP_TIMEOUT_S)

            def teardown(self):
                noter("teardown")
                _time.sleep(30)  # teardown bloque : la VM sort quand meme au bout du delai
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    assert vm.attendre("setup")[0]["delai"] == 1
    depart = time.monotonic()
    faux_serveur.envoyer_rappel("arret", delai_ms=1000)
    code = vm.fin(DELAI)
    duree = time.monotonic() - depart
    assert len(vm.evenements("teardown")) == 1
    assert code == 0, vm.stderr()
    assert 0.9 <= duree < 1 + 2.5


# exigence: NSO-PYAPI-CBCREATE-05
def test_service_propriete_maapi_et_start_stop(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class S(Service):
            def start(self):
                noter("start", ident=id(self))

            def stop(self):
                noter("stop", ident=id(self))

            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                m = self.maapi
                refus = None
                try:
                    self.maapi = None
                except AttributeError as e:
                    refus = type(e).__name__
                noter("create", ident=id(self), maapi=isinstance(m, ncs.maapi.Maapi),
                      meme=self.maapi is m, refus=refus)


        class Main(Application):
            def setup(self):
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    assert isinstance(ncs.application.Service.__dict__["maapi"], property)
    assert ncs.application.Service.__dict__["maapi"].fset is None
    starts = vm.attendre("start")
    assert len(starts) == 1
    assert "succes" in _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{a}",
                                                      _transaction_service(faux_serveur, 900141)))
    e = vm.attendre("create")[0]
    assert e["maapi"] is True and e["meme"] is True and e["refus"] == "AttributeError"
    assert e["ident"] == starts[0]["ident"] and starts[0]["t"] < e["t"]
    assert vm.evenements("stop") == []
    faux_serveur.envoyer_rappel("arret", delai_ms=1000)
    assert vm.fin(DELAI) == 0
    stops = vm.evenements("stop")
    assert len(stops) == 1 and stops[0]["ident"] == starts[0]["ident"]


# exigence: NSO-PYAPI-VM-05
def test_multiprocessing_recu_dans_bonjour_avertit(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                noter("create", pid=_os.getpid())


        class Main(Application):
            def setup(self):
                noter("setup", pid=_os.getpid())
                self.register_service("pt-1", S)
                self.register_service("pt-2", S)
    """}, [("p-essai", "principal", "essai.main.Main")], demande="MULTIPROCESSING", effectif="THREADING")
    vm.pret()
    avertissements = _attendre(
        lambda: [j for j in faux_serveur.champs("Journal")
                 if j["niveau"] == "NIVEAU_AVERTISSEMENT" and "multiprocessing" in j["message"].lower()],
        message="avertissement multiprocessing")
    assert len(avertissements) == 1
    assert avertissements[0]["contexte"]["vm"] == faux_serveur.vm
    for numero, point in ((900151, "pt-1"), (900152, "pt-2")):
        assert "succes" in _reponse(faux_serveur, _create(faux_serveur, point, "/sv:svc{a}",
                                                          _transaction_service(faux_serveur, numero)))
    pid = vm.attendre("setup")[0]["pid"]
    assert [e["pid"] for e in vm.attendre("create", 2)] == [pid, pid]  # fils d'execution, pas de processus
    assert pid == vm.processus.pid


# exigence: BRIEF-SIG-4
def test_traceparent_de_la_demande_dans_les_appels_du_rappel(faux_serveur, lancer_vm):
    vm = lancer_vm({"essai": """
        import ncs.template


        class S(Service):
            @Service.create
            def cb_create(self, tctx, root, service, proplist):
                service.vlan = 5
                lu = str(service.device)
                ncs.template.Template(service).apply("tpl-trace")
                self.log.info("trace-" + str(service.name))
                noter("create", lu=lu)


        class Main(Application):
            def setup(self):
                self.log.info("hors-rappel")
                self.register_service("pt-1", S)
    """}, [("p-essai", "principal", "essai.main.Main")])
    vm.pret()
    _attendre(lambda: any("hors-rappel" in j["message"] for j in faux_serveur.champs("Journal")),
              message="journal de setup")
    tous = []
    for nom, numero, tp in (("a", 900161, TP_A), ("b", 900162, TP_B)):
        debut = len(faux_serveur.appels)
        r = _reponse(faux_serveur, _create(faux_serveur, "pt-1", "/sv:svc{%s}" % nom,
                                           _transaction_service(faux_serveur, numero), traceparent=tp))
        assert "succes" in r, r
        _attendre(lambda: any(("trace-" + nom) in j["message"] for j in faux_serveur.champs("Journal", debut)),
                  message="journal du rappel")
        appels = _appels_avec_contexte(faux_serveur, debut)
        noms = {n for n, _ in appels}
        assert {"Ecrire", "Lire", "AppliquerTemplate", "Journal"} <= noms, noms
        for n, c in appels:
            assert c["contexte"]["traceparent"] == tp, (n, c)
        tous.append(tp)
    assert tous == [TP_A, TP_B]
    hors = [j for j in faux_serveur.champs("Journal") if "hors-rappel" in j["message"]][0]
    assert hors["contexte"]["traceparent"] not in (TP_A, TP_B)
    assert len(vm.attendre("create", 2)) == 2
