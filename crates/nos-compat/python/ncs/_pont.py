"""Client prive du pont gRPC entre la VM Python et le serveur."""

import os as _os
import threading as _threading
import uuid as _uuid

VARIABLE_ADRESSE = "NOS_PONT_ADRESSE"
VARIABLE_JETON = "NOS_PONT_JETON"
VARIABLE_VM = "NOS_VM_NOM"
VARIABLE_TRACEPARENT = "TRACEPARENT"
METADONNEE_JETON = "nos-jeton"
VERSION_PROTOCOLE = 1
SUFFIXE_NON_PRIS_EN_CHARGE = "non pris en charge par NOS"

_verrou = _threading.RLock()
_instance = None
_jeton = None
_trace = _threading.local()
_trace_processus = None


def non_pris_en_charge(nom):
    """Construit l'erreur normalisee pour une API hors perimetre."""
    return NotImplementedError("%s : %s" % (nom, SUFFIXE_NON_PRIS_EN_CHARGE))


class ErreurPont(Exception):
    """Erreur metier privee retournee par le serveur."""

    CODE_INCONNU = 0
    CODE_DONNEES = 1
    CODE_CONFLIT = 2
    CODE_DELAI = 3
    CODE_NON_SUPPORTE = 4
    CODE_INTERNE = 5
    CODE_EXCEPTION = 6

    def __init__(self, code=0, classe="", message="", trace=""):
        super().__init__(message)
        self.code = code
        self.classe = classe
        self.message = message
        self.trace = trace

    def __str__(self):
        return self.message or self.classe or "erreur du pont"


def adresse_du_pont():
    """Lit et normalise l'adresse de socket definie par le serveur."""
    adresse = _os.environ.get(VARIABLE_ADRESSE)
    if not adresse:
        from ncs.maagic import Error
        raise Error("variable NOS_PONT_ADRESSE absente")
    return adresse if adresse.startswith("unix:") else "unix:" + adresse


def lire_jeton():
    """Lit le jeton une fois, le retire de l'environnement et le garde prive."""
    global _jeton
    with _verrou:
        if _jeton is None:
            valeur = _os.environ.pop(VARIABLE_JETON, None)
            if not valeur:
                from ncs.maagic import Error
                raise Error("variable NOS_PONT_JETON absente")
            _jeton = valeur
        return _jeton


def surveiller_parent(periode_ms, a_la_sortie):
    """Surveille le processus parent ; une periode nulle desactive le fil."""
    arret = _threading.Event()
    if not periode_ms:
        return arret
    parent = _os.getppid()

    def _surveiller():
        while not arret.wait(max(1, periode_ms) / 1000.0):
            if _os.getppid() != parent:
                a_la_sortie()
                return

    _threading.Thread(target=_surveiller, name="ncs-parent", daemon=True).start()
    return arret


def traceparent():
    """Rend la trace du fil ou une trace W3C stable pour le processus."""
    local = getattr(_trace, "valeur", None)
    if local:
        return local
    global _trace_processus
    with _verrou:
        if _trace_processus is None:
            _trace_processus = _os.environ.get(VARIABLE_TRACEPARENT)
            if not _trace_processus:
                _trace_processus = "00-%s-%s-01" % (_uuid.uuid4().hex, _uuid.uuid4().hex[:16])
        return _trace_processus


def poser_traceparent(valeur):
    """Pose le contexte de trace du fil courant ; None retire le contexte local."""
    if valeur is None:
        if hasattr(_trace, "valeur"):
            del _trace.valeur
    else:
        _trace.valeur = valeur


def convertir_erreur(erreur):
    """Convertit une erreur metier en exception de l'API Python."""
    if erreur is None:
        return None
    code = getattr(erreur, "code", 0)
    if code == 0 and not getattr(erreur, "message", "") and not getattr(erreur, "classe", ""):
        return None
    message = getattr(erreur, "message", "") or getattr(erreur, "classe", "") or "erreur du pont"
    from ncs.maagic import Error
    if code == 2:
        from ncs.maapi import ConflictError
        return ConflictError(message)
    if code == 3:
        return TimeoutError(message)
    if code == 4:
        return non_pris_en_charge(message)
    if code in (5, 0):
        return Error("erreur interne du serveur : " + message, code=code)
    if code == 6:
        return Error(message, code=code)
    chemin = None
    if message.startswith("/") and " : " in message:
        chemin = message.split(" : ", 1)[0]
    return Error(message, path=chemin, code=code)


class ClientPont(object):
    """Canal gRPC singleton avec metadonnees privees et conversion des erreurs."""

    def __init__(self, adresse, jeton, vm):
        import grpc
        from ncs._proto import pont_python_pb2_grpc
        self._grpc = grpc
        self._canal = grpc.insecure_channel(
            adresse, options=(("grpc.default_authority", "localhost"),)
        )
        self._stub = pont_python_pb2_grpc.ServeurStub(self._canal)
        self._jeton = jeton
        self._vm = vm

    def contexte(self, transaction=0):
        """Construit le contexte lie a la VM et a la transaction courante."""
        from ncs._proto import pont_python_pb2 as pb
        return pb.Contexte(vm=self._vm, transaction=transaction, traceparent=traceparent())

    def appeler(self, rpc, requete):
        """Envoie un RPC avec delai borne et sans exposer le jeton dans les erreurs."""
        appel = getattr(self._stub, rpc)
        try:
            delai = 30 if rpc == "OuvrirSession" else 120
            reponse = appel(requete, timeout=delai, metadata=((METADONNEE_JETON, self._jeton),))
        except self._grpc.RpcError as erreur:
            code = erreur.code()
            details = "echec de l'appel au pont"
            if code == self._grpc.StatusCode.UNAVAILABLE:
                raise ConnectionError(details) from None
            if code == self._grpc.StatusCode.DEADLINE_EXCEEDED:
                raise TimeoutError(details) from None
            from ncs.maagic import Error
            if code == self._grpc.StatusCode.UNAUTHENTICATED:
                raise Error("jeton refuse par le serveur") from None
            raise Error("appel du pont refuse (%s)" % getattr(code, "name", "protocole")) from None
        metier = convertir_erreur(getattr(reponse, "erreur", None))
        if metier is not None:
            raise metier
        return reponse

    def ouvrir_rappels(self, messages_vm):
        """Ouvre le flux bidirectionnel de rappels."""
        return self._stub.Rappels(messages_vm, metadata=((METADONNEE_JETON, self._jeton),))

    def fermer(self):
        """Ferme le canal gRPC."""
        self._canal.close()


def client():
    """Rend l'unique client du processus et retire le jeton de l'environnement."""
    global _instance
    with _verrou:
        if _instance is None:
            adresse = adresse_du_pont()
            jeton = lire_jeton()
            vm = _os.environ.get(VARIABLE_VM, "")
            _instance = ClientPont(adresse, jeton, vm)
        return _instance


def reinitialiser():
    """Ferme et oublie le client et les valeurs privees pour les tests."""
    global _instance, _jeton, _trace_processus
    with _verrou:
        if _instance is not None:
            _instance.fermer()
        _instance = None
        _jeton = None
        _trace_processus = None
        poser_traceparent(None)
