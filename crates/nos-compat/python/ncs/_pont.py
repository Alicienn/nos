"""Client du pont gRPC entre la machine virtuelle Python et le serveur NOS.

Module PRIVE du paquet `ncs` : aucun code client ne l'importe. Il est la seule porte de la VM
vers les donnees : un canal gRPC unique par processus, le jeton en metadonnee de chaque appel,
la trace W3C reprise et propagee, les erreurs du pont converties en exceptions Python.

Contrat de WP602, corps ecrits par WP613 (sauf l'exception `ErreurPont` et l'assistant
`non_pris_en_charge`, complets des maintenant). Ce module n'importe JAMAIS `grpc` en tete de
fichier : les modules publics s'importent donc meme sans `grpcio` ; l'import se fait dans
`client()`. WP613 garde cette regle.

Statut : J6 (WP613). Exigences : BRIEF-PROD-1, BRIEF-TECH-16, BRIEF-JUR-4.
"""

VARIABLE_ADRESSE = "NOS_PONT_ADRESSE"
VARIABLE_JETON = "NOS_PONT_JETON"
VARIABLE_VM = "NOS_VM_NOM"
VARIABLE_TRACEPARENT = "TRACEPARENT"
METADONNEE_JETON = "nos-jeton"
VERSION_PROTOCOLE = 1

SUFFIXE_NON_PRIS_EN_CHARGE = "non pris en charge par NOS"


def non_pris_en_charge(nom):
    """Fabrique l'exception d'une fonction qui n'existe pas (encore) dans NOS.

    Le message a toujours la forme `<nom pointe> : non pris en charge par NOS` : c'est
    la source de l'inventaire par observation (le journal de la VM le montre quand un paquet
    reel s'arrete dessus). A utiliser ainsi : `raise _pont.non_pris_en_charge("ncs.x.f")`.

    Statut : J6 (WP602, complet). Exigence : BRIEF-JUR-4. Voir fiche `ncs`, page d'index.
    """
    return NotImplementedError("%s : %s" % (nom, SUFFIXE_NON_PRIS_EN_CHARGE))


class ErreurPont(Exception):
    """Erreur metier rendue par le serveur dans le champ `erreur` d'une reponse du pont.

    Porte le code (valeurs de l'enumeration `CodeErreur` du `.proto`), la classe, le message et
    la trace. Ne contient jamais le jeton. Elle est PRIVEE : `convertir_erreur` la transforme
    en exception publique avant qu'elle ne sorte de `ncs`.

    Statut : J6 (WP602, complet). Exigence : BRIEF-PROD-1. Voir fiche `ncs`, page d'index.
    """

    CODE_INCONNU = 0
    CODE_DONNEES = 1
    CODE_CONFLIT = 2
    CODE_DELAI = 3
    CODE_NON_SUPPORTE = 4
    CODE_INTERNE = 5
    CODE_EXCEPTION = 6

    def __init__(self, code=0, classe="", message="", trace=""):
        Exception.__init__(self, message)
        self.code = code
        self.classe = classe
        self.message = message
        self.trace = trace

    def __str__(self):
        return self.message or self.classe or "erreur du pont"


def adresse_du_pont():
    """Lit l'adresse du serveur dans `NOS_PONT_ADRESSE` ; l'erreur, si absente, nomme la variable.

    Statut : J6 (WP613). Exigence : BRIEF-PROD-1. Voir fiche `ncs.maapi`, classe `Maapi`.
    """
    raise NotImplementedError("WP613")


def client():
    """Rend le client gRPC unique du processus, cree au premier appel (import de `grpc` ici).

    Sur par appels concurrents de plusieurs fils d'execution. Le jeton `NOS_PONT_JETON` part en
    metadonnee `nos-jeton` de chaque appel et n'apparait dans aucun message d'erreur.

    Statut : J6 (WP613). Exigence : BRIEF-PROD-1, BRIEF-TECH-16. Voir fiche `ncs.maapi`, classe `Maapi`.
    """
    raise NotImplementedError("WP613")


def reinitialiser():
    """Ferme et oublie le client unique (pour les tests : un faux serveur par test).

    Statut : J6 (WP613). Exigence : BRIEF-TECH-16. Voir fiche `ncs.maapi`, classe `Maapi`.
    """
    raise NotImplementedError("WP613")


def traceparent():
    """Rend le contexte de trace W3C a joindre aux appels du fil courant.

    Dans un rappel : le `traceparent` de la demande en cours ; hors rappel : la variable
    d'environnement `TRACEPARENT`, ou un identifiant cree une fois par processus.

    Statut : J6 (WP613). Exigence : BRIEF-SIG-4. Voir fiche `ncs.maapi`, classe `Maapi`.
    """
    raise NotImplementedError("WP613")


def poser_traceparent(valeur):
    """Fixe le `traceparent` du fil courant (variable propre au fil, posee par `ncs.application`).

    Statut : J6 (WP613). Exigence : BRIEF-SIG-4. Voir fiche `ncs.application`, classe `Service`.
    """
    raise NotImplementedError("WP613")


def convertir_erreur(erreur):
    """Transforme une `ErreurPont` (ou le message `ErreurPont` du `.proto`) en exception publique.

    Table (voir la proposition de WP602, section 4) : donnees -> `ncs.maagic.Error` ; conflit ->
    `ncs.maapi.ConflictError` ; delai -> `TimeoutError` ; non supporte -> `NotImplementedError`
    se terminant par `non pris en charge par NOS` ; interne et inconnu ->
    `ncs.maagic.Error`. Rend l'exception ; l'appelant la leve.

    Statut : J6 (WP613). Exigence : BRIEF-PROD-1, NSO-PYAPI-MAAPI-06. Voir fiche `ncs.maagic`, classe `Error`.
    """
    raise NotImplementedError("WP613")


class ClientPont(object):
    """Connexion gRPC vers le pont : un canal, un jeton, un nom de VM.

    `appeler(rpc, requete)` envoie une demande unaire et rend la reponse ; si la reponse porte
    une `erreur`, `convertir_erreur` est appliquee et l'exception levee. `contexte(transaction)`
    construit le message `Contexte` (VM, transaction, traceparent). `ouvrir_rappels` ouvre le
    flux bidirectionnel `Rappels` (utilise par `ncs.application`). Aucun port reseau : l'adresse
    est une socket Unix posee par le serveur.

    Statut : J6 (WP613). Exigence : BRIEF-PROD-1, BRIEF-SIG-4. Voir fiche `ncs.maapi`, classe `Maapi`.
    """

    def __init__(self, adresse, jeton, vm):
        raise NotImplementedError("WP613")

    def contexte(self, transaction=0):
        """Construit le `Contexte` d'une demande (nom de VM, transaction, trace).

        Statut : J6 (WP613). Exigence : BRIEF-SIG-4. Voir fiche `ncs.maapi`, classe `Transaction`.
        """
        raise NotImplementedError("WP613")

    def appeler(self, rpc, requete):
        """Envoie une demande unaire (`rpc` = nom du service du `.proto`) et rend la reponse.

        Statut : J6 (WP613). Exigence : BRIEF-PROD-1. Voir fiche `ncs.maapi`, classe `Maapi`.
        """
        raise NotImplementedError("WP613")

    def ouvrir_rappels(self, messages_vm):
        """Ouvre le flux `Rappels` : `messages_vm` est un iterateur de `MessageVm` ; rend les `MessageServeur`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-VM-06. Voir fiche `ncs.application`, classe `Application`.
        """
        raise NotImplementedError("WP613")

    def fermer(self):
        """Ferme le canal.

        Statut : J6 (WP613). Exigence : BRIEF-PROD-1. Voir fiche `ncs.maapi`, classe `Maapi`.
        """
        raise NotImplementedError("WP613")
