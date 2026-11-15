"""Fixtures communes des tests Python de `ncs` (WP613T ; reprises sans modification par WP614T et WP615T).

`faux_serveur` : un VRAI serveur gRPC (grpcio) qui implemente le service `Serveur` du `.proto` du
pont, sur une socket Unix dans un dossier temporaire (aucun port reseau). Il garde des donnees en
memoire, enregistre chaque appel recu et sait injecter des erreurs. Il sert de pont de test : le
code Python de `ncs` le joint comme il joindrait le serveur Rust.

`environnement_pont` : pose `NOS_PONT_ADRESSE`, `NOS_PONT_JETON`, `NOS_VM_NOM` et remet a zero le
client unique de `ncs._pont` avant et apres chaque test.

Ecrit par le projet : aucun code ni texte venant de NSO.
"""

import functools
import itertools
import os
import queue
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
from concurrent import futures
from pathlib import Path

import grpc
import pytest

# Le paquet `ncs` est dans `crates/nos-compat/python` (dossier parent de `tests`).
_RACINE_PYTHON = str(Path(__file__).resolve().parent.parent)
if _RACINE_PYTHON not in sys.path:
    sys.path.insert(0, _RACINE_PYTHON)

from google.protobuf import json_format  # noqa: E402

from ncs._proto import pont_python_pb2 as pb  # noqa: E402

_SERVICE = "nos.pont.v1.Serveur"
_METADONNEE_JETON = "nos-jeton"

# Appels qui doivent citer l'identifiant d'une transaction ouverte.
_APPELS_DE_TRANSACTION = frozenset(
    ["FermerTransaction", "Lire", "Ecrire", "Creer", "Supprimer", "Existe", "ListerCles", "Schema",
     "AppliquerTemplate", "Valider", "Appliquer", "Abandonner"]
)

_GENRES = {
    "autre": pb.GENRE_NOEUD_AUTRE,
    "conteneur": pb.GENRE_NOEUD_CONTENEUR,
    "liste": pb.GENRE_NOEUD_LISTE,
    "feuille": pb.GENRE_NOEUD_FEUILLE,
    "liste_de_feuilles": pb.GENRE_NOEUD_LISTE_DE_FEUILLES,
}

_CLE_ENTRE_ACCOLADES = re.compile(r'\{(?:"[^"]*"|[^}])*\}')


def _est_repete(champ):
    est = getattr(champ, "is_repeated", None)
    if est is not None:
        return bool(est)
    return champ.label == champ.LABEL_REPEATED


def _valeur_simple(champ, valeur):
    if champ.enum_type is not None:
        return champ.enum_type.values_by_number[valeur].name
    return valeur


def en_dict(message):
    """Rend les champs d'un message du pont sous forme de dictionnaire (noms du `.proto`).

    Les enumerations sont rendues par leur nom ; un sous-message absent n'est pas rendu ; un
    membre de `oneof` non pose n'est pas rendu ; les champs scalaires gardent leur valeur par defaut.
    """
    res = {}
    for champ in message.DESCRIPTOR.fields:
        nom = champ.name
        if champ.containing_oneof is not None and message.WhichOneof(champ.containing_oneof.name) != nom:
            continue
        valeur = getattr(message, nom)
        if _est_repete(champ):
            if champ.message_type is not None:
                res[nom] = [en_dict(x) for x in valeur]
            else:
                res[nom] = [_valeur_simple(champ, x) for x in valeur]
        elif champ.message_type is not None:
            if message.HasField(nom):
                res[nom] = en_dict(valeur)
        else:
            res[nom] = _valeur_simple(champ, valeur)
    return res


def _serialiser(reponse):
    if isinstance(reponse, (bytes, bytearray)):
        return bytes(reponse)
    return reponse.SerializeToString()


class FauxServeur(object):
    """Serveur gRPC de test du pont. Voir l'en-tete du module.

    Attributs et methodes de l'interface fixee par WP613T :
      adresse, jeton, appels, donnees, charger_modele(schema), injecter_erreur(rpc, code, message,
      fois=1), retarder(rpc, secondes), envoyer_rappel(genre, **champs), reponses_rappels,
      attendre_appel(nom, delai=5).
    Ajouts : vm, noms(), champs(nom), compter(nom), ids_sessions, ids_transactions,
    sessions_ouvertes, transactions_ouvertes, commits, refus, resultat_dry_run, injecter_octets(),
    arreter().
    """

    def __init__(self, dossier):
        self.dossier = dossier
        self.chemin = os.path.join(dossier, "p.sock")
        # `NOS_PONT_ADRESSE` : le chemin de la socket Unix (sans prefixe).
        self.adresse = self.chemin
        self.jeton = secrets.token_hex(32)  # 64 caracteres hexadecimaux, comme le vrai jeton
        self.vm = "vm-test"
        self.appels = []  # couples (nom de RPC, champs de la requete)
        self.metadonnees = []  # metadonnees de chaque appel, meme ordre que `appels`
        self.donnees = {}  # chemin -> valeur texte
        self.refus = 0  # appels refuses pour jeton faux ou absent (non comptes dans `appels`)
        self.commits = 0  # Appliquer sans dry-run
        self.resultat_dry_run = "ce0 : set leaf 7"
        self.avertissements = []
        self.reponses_rappels = []
        self.ids_sessions = []
        self.ids_transactions = []
        self._sessions = {}
        self._transactions = {}
        self._abandonnees = set()
        self._modele = {}
        self._injections = {}
        self._retards = {}
        self._consommes = {}
        self._verrou = threading.RLock()
        self._cond = threading.Condition(self._verrou)
        self._compteur_session = itertools.count(101)
        self._compteur_transaction = itertools.count(7001)
        self._compteur_demande = itertools.count(1)
        self._file_rappels = queue.Queue()
        self._arrete = False
        self._serveur = grpc.server(futures.ThreadPoolExecutor(max_workers=16))
        self._serveur.add_generic_rpc_handlers((self._gestionnaires(),))
        if self._serveur.add_insecure_port("unix:" + self.chemin) == 0:
            raise RuntimeError("le faux serveur n'a pas pu ouvrir sa socket Unix")

    # ------------------------------------------------------------------ cycle de vie

    def demarrer(self):
        self._serveur.start()

    def arreter(self):
        """Arrete le serveur ; les appels suivants du client echouent (UNAVAILABLE)."""
        self._arrete = True
        self._file_rappels.put(None)
        self._serveur.stop(0).wait(5)

    # ------------------------------------------------------------------ interface de test

    @property
    def sessions_ouvertes(self):
        with self._verrou:
            return dict(self._sessions)

    @property
    def transactions_ouvertes(self):
        with self._verrou:
            return dict(self._transactions)

    def noms(self, depuis=0):
        """Noms des RPC recus, dans l'ordre (a partir de l'indice `depuis`)."""
        with self._verrou:
            return [n for n, _ in self.appels[depuis:]]

    def champs(self, nom, depuis=0):
        """Champs des requetes recues pour le RPC `nom`, dans l'ordre."""
        with self._verrou:
            return [c for n, c in self.appels[depuis:] if n == nom]

    def compter(self, nom):
        return len(self.champs(nom))

    def charger_modele(self, schema):
        """Charge un schema : dictionnaire `chemin sans cles -> description`.

        Une description a les cles : `nom`, `espace_de_noms`, `genre` (`autre`, `conteneur`,
        `liste`, `feuille`, `liste_de_feuilles`), `type_yang`, `cles`, `enfants`, `presence`, `config`.
        """
        with self._verrou:
            self._modele = dict(schema)

    def injecter_erreur(self, rpc, code, message, fois=1):
        """Fait echouer les `fois` prochains appels du RPC `rpc`.

        `code` : un `grpc.StatusCode` (faute de protocole, statut gRPC) ; ou un nom de
        `CodeErreur` sans prefixe (`"DONNEES"`, `"CONFLIT"`, `"DELAI"`, `"NON_SUPPORTE"`,
        `"INTERNE"`...) ou son entier (erreur metier rendue dans le champ `erreur`).
        """
        with self._verrou:
            self._injections.setdefault(rpc, []).append(
                {"code": code, "message": message, "octets": None, "restant": fois})

    def injecter_octets(self, rpc, octets, fois=1):
        """Fait repondre `octets` (un message mal forme) aux `fois` prochains appels de `rpc`."""
        with self._verrou:
            self._injections.setdefault(rpc, []).append(
                {"code": None, "message": "", "octets": bytes(octets), "restant": fois})

    def retarder(self, rpc, secondes):
        """Fait attendre `secondes` avant de repondre a chaque appel de `rpc`."""
        with self._verrou:
            self._retards[rpc] = secondes

    def attendre_appel(self, nom, delai=5):
        """Attend un appel `nom` pas encore rendu ; rend ses champs ; `AssertionError` au delai."""
        fin = time.monotonic() + delai
        with self._cond:
            while True:
                vus = self._consommes.get(nom, 0)
                trouves = [c for n, c in self.appels if n == nom]
                if len(trouves) > vus:
                    self._consommes[nom] = vus + 1
                    return trouves[vus]
                reste = fin - time.monotonic()
                if reste <= 0:
                    raise AssertionError("aucun appel %s recu en %s s" % (nom, delai))
                self._cond.wait(reste)

    def envoyer_rappel(self, genre, **champs):
        """Envoie a la VM, sur le flux `Rappels`, une demande `create`, `modification` ou `arret`.

        `champs` : champs du message (noms du `.proto`, enumerations par leur nom). Rend `id_demande`.
        """
        message = pb.MessageServeur()
        message.id_demande = next(self._compteur_demande)
        sous = getattr(message, genre)
        sous.SetInParent()
        json_format.ParseDict(champs, sous)
        self._file_rappels.put(message)
        return message.id_demande

    # ------------------------------------------------------------------ service

    def _gestionnaires(self):
        service = pb.DESCRIPTOR.services_by_name["Serveur"]
        gestionnaires = {}
        for methode in service.methods:
            requete = getattr(pb, methode.input_type.name)
            if methode.client_streaming or methode.server_streaming:
                gestionnaires[methode.name] = grpc.stream_stream_rpc_method_handler(
                    self._flux, request_deserializer=requete.FromString, response_serializer=_serialiser)
            else:
                gestionnaires[methode.name] = grpc.unary_unary_rpc_method_handler(
                    functools.partial(self._traiter, methode.name),
                    request_deserializer=requete.FromString, response_serializer=_serialiser)
        return grpc.method_handlers_generic_handler(_SERVICE, gestionnaires)

    def _jeton_valide(self, contexte):
        meta = dict((m[0], m[1]) for m in contexte.invocation_metadata())
        return meta.get(_METADONNEE_JETON) == self.jeton, meta

    def _prendre_injection(self, nom):
        with self._verrou:
            for inj in self._injections.get(nom, []):
                if inj["restant"] > 0:
                    inj["restant"] -= 1
                    return inj
        return None

    def _traiter(self, nom, requete, contexte):
        valide, meta = self._jeton_valide(contexte)
        if not valide:
            with self._verrou:
                self.refus += 1
            contexte.abort(grpc.StatusCode.UNAUTHENTICATED, "jeton refuse")
        with self._cond:
            self.appels.append((nom, en_dict(requete)))
            self.metadonnees.append(meta)
            self._cond.notify_all()
        retard = self._retards.get(nom)
        if retard:
            time.sleep(retard)
        injection = self._prendre_injection(nom)
        if injection is not None:
            if injection["octets"] is not None:
                return injection["octets"]
            if isinstance(injection["code"], grpc.StatusCode):
                contexte.abort(injection["code"], injection["message"])
            reponse = getattr(pb, self._classe_reponse(nom))()
            if "erreur" in reponse.DESCRIPTOR.fields_by_name:
                code = injection["code"]
                if isinstance(code, str):
                    code = pb.CodeErreur.Value("CODE_ERREUR_" + code)
                reponse.erreur.code = code
                reponse.erreur.classe = "ErreurFaux"
                reponse.erreur.message = injection["message"]
            return reponse
        if getattr(requete, "contexte", None) is not None and requete.contexte.vm != self.vm:
            contexte.abort(grpc.StatusCode.PERMISSION_DENIED, "vm differente de celle du jeton")
        if nom in _APPELS_DE_TRANSACTION:
            transaction = requete.contexte.transaction
            with self._verrou:
                connue = transaction in self._transactions or (
                    nom == "FermerTransaction" and transaction in self._abandonnees)
            if not connue:
                contexte.abort(grpc.StatusCode.FAILED_PRECONDITION, "transaction inconnue")
        with self._verrou:
            fonction = getattr(self, "_rpc_" + nom, None)
            if fonction is None:
                return getattr(pb, self._classe_reponse(nom))()
            return fonction(requete, contexte)

    @staticmethod
    def _classe_reponse(nom):
        service = pb.DESCRIPTOR.services_by_name["Serveur"]
        return service.methods_by_name[nom].output_type.name

    @staticmethod
    def _erreur(reponse, code, message):
        reponse.erreur.code = pb.CodeErreur.Value("CODE_ERREUR_" + code)
        reponse.erreur.classe = "ErreurFaux"
        reponse.erreur.message = message
        return reponse

    # -- sessions et transactions

    def _rpc_Bonjour(self, requete, contexte):
        reponse = pb.BonjourReponse(version_protocole=1, version_ncs_emulee="6.1.21")
        if requete.version_protocole != 1:
            self._erreur(reponse, "VERSION_PROTOCOLE", "version refusee")
        return reponse

    def _rpc_OuvrirSession(self, requete, contexte):
        identifiant = next(self._compteur_session)
        self._sessions[identifiant] = {"utilisateur": requete.utilisateur, "contexte": requete.nom_contexte}
        self.ids_sessions.append(identifiant)
        return pb.OuvrirSessionReponse(session=identifiant)

    def _rpc_FermerSession(self, requete, contexte):
        reponse = pb.FermerSessionReponse()
        if requete.session not in self._sessions:
            return self._erreur(reponse, "DONNEES", "session inconnue")
        del self._sessions[requete.session]
        return reponse

    def _rpc_OuvrirTransaction(self, requete, contexte):
        if requete.session not in self._sessions:
            contexte.abort(grpc.StatusCode.FAILED_PRECONDITION, "session inconnue")
        identifiant = next(self._compteur_transaction)
        cible = requete.WhichOneof("cible")
        self._transactions[identifiant] = {
            "session": requete.session,
            "mode": requete.mode,
            "base": requete.base if cible == "base" else None,
        }
        self.ids_transactions.append(identifiant)
        return pb.OuvrirTransactionReponse(transaction=identifiant)

    def _rpc_FermerTransaction(self, requete, contexte):
        self._transactions.pop(requete.contexte.transaction, None)
        self._abandonnees.discard(requete.contexte.transaction)
        return pb.FermerTransactionReponse()

    def _rpc_Abandonner(self, requete, contexte):
        identifiant = requete.contexte.transaction
        self._transactions.pop(identifiant, None)
        self._abandonnees.add(identifiant)
        return pb.AbandonnerReponse()

    # -- donnees

    def _existe(self, chemin):
        return chemin in self.donnees or any(
            cle.startswith(chemin + "/") for cle in self.donnees)

    def _rpc_Lire(self, requete, contexte):
        if requete.chemin in self.donnees:
            return pb.LireReponse(present=True, valeur=self.donnees[requete.chemin])
        return pb.LireReponse(present=False)

    def _rpc_Ecrire(self, requete, contexte):
        reponse = pb.EcrireReponse()
        transaction = self._transactions[requete.contexte.transaction]
        if transaction["mode"] != pb.MODE_ECRITURE:
            return self._erreur(reponse, "DONNEES", "transaction de lecture")
        self.donnees[requete.chemin] = requete.valeur
        return reponse

    def _rpc_Creer(self, requete, contexte):
        reponse = pb.CreerReponse()
        if self._existe(requete.chemin):
            return self._erreur(reponse, "DONNEES", "l'element existe deja")
        self.donnees[requete.chemin] = ""
        return reponse

    def _rpc_Supprimer(self, requete, contexte):
        reponse = pb.SupprimerReponse()
        if not self._existe(requete.chemin):
            return self._erreur(reponse, "DONNEES", "l'element n'existe pas")
        for cle in [c for c in self.donnees if c == requete.chemin or c.startswith(requete.chemin + "/")]:
            del self.donnees[cle]
        return reponse

    def _rpc_Existe(self, requete, contexte):
        return pb.ExisteReponse(existe=self._existe(requete.chemin))

    def _rpc_Schema(self, requete, contexte):
        reponse = pb.SchemaReponse()
        sans_cles = _CLE_ENTRE_ACCOLADES.sub("", requete.chemin)
        description = self._modele.get(sans_cles)
        if description is None:
            return self._erreur(reponse, "DONNEES", "noeud inconnu")
        noeud = reponse.noeud
        noeud.nom = description.get("nom", sans_cles.rsplit("/", 1)[-1])
        noeud.espace_de_noms = description.get("espace_de_noms", "")
        noeud.genre = _GENRES[description.get("genre", "autre")]
        noeud.type_yang = description.get("type_yang", "")
        noeud.cles.extend(description.get("cles", []))
        noeud.enfants.extend(description.get("enfants", []))
        noeud.presence = bool(description.get("presence", False))
        noeud.config = bool(description.get("config", True))
        return reponse

    def _rpc_Valider(self, requete, contexte):
        return pb.ValiderReponse(avertissements=list(self.avertissements))

    def _rpc_Appliquer(self, requete, contexte):
        if requete.parametres.dry_run:
            return pb.AppliquerReponse(resultat=self.resultat_dry_run)
        self.commits += 1
        return pb.AppliquerReponse()

    # ------------------------------------------------------------------ flux Rappels

    def _flux(self, iterateur, contexte):
        valide, _ = self._jeton_valide(contexte)
        if not valide:
            with self._verrou:
                self.refus += 1
            contexte.abort(grpc.StatusCode.UNAUTHENTICATED, "jeton refuse")
        premier = next(iterateur, None)
        with self._cond:
            self.appels.append(("Rappels", en_dict(premier) if premier is not None else {}))
            self.metadonnees.append({})
            self._cond.notify_all()
        fini = threading.Event()

        def lire():
            try:
                for message in iterateur:
                    if message.WhichOneof("corps") == "reponse":
                        with self._cond:
                            self.reponses_rappels.append(en_dict(message.reponse))
                            self._cond.notify_all()
            except Exception:  # le flux se ferme : rien a rapporter
                pass
            finally:
                fini.set()

        threading.Thread(target=lire, daemon=True).start()
        while not fini.is_set() and contexte.is_active() and not self._arrete:
            try:
                message = self._file_rappels.get(timeout=0.1)
            except queue.Empty:
                continue
            if message is None:
                return
            yield message


@pytest.fixture
def faux_serveur(tmp_path_factory):
    """Un faux serveur du pont, demarre, sur une socket Unix temporaire ; arrete a la fin du test."""
    dossier = str(tmp_path_factory.mktemp("s"))
    if len(os.path.join(dossier, "p.sock")) > 100:  # limite des noms de socket Unix (108 octets)
        dossier = tempfile.mkdtemp(prefix="nos")
    serveur = FauxServeur(dossier)
    serveur.demarrer()
    try:
        yield serveur
    finally:
        serveur.arreter()
        shutil.rmtree(dossier, ignore_errors=True)


def _remettre_a_zero_pont():
    import ncs._pont as pont

    try:
        pont.reinitialiser()
    except NotImplementedError:
        # Squelette de WP602 : rien a remettre a zero ; le test echouera sur le vrai appel.
        pass


@pytest.fixture
def environnement_pont(faux_serveur, monkeypatch):
    """Pose l'environnement que le serveur donne a la VM et remet a zero le client unique."""
    monkeypatch.setenv("NOS_PONT_ADRESSE", faux_serveur.adresse)
    monkeypatch.setenv("NOS_PONT_JETON", faux_serveur.jeton)
    monkeypatch.setenv("NOS_VM_NOM", faux_serveur.vm)
    monkeypatch.delenv("TRACEPARENT", raising=False)
    _remettre_a_zero_pont()
    yield faux_serveur
    _remettre_a_zero_pont()
