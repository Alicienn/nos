"""Talons gRPC du service `nos.pont.v1.Serveur`, ECRITS A LA MAIN avec l'API generique de `grpc`.

Le plugin gRPC de protoc (`grpcio-tools`) n'est pas dans le brief : ce fichier ne l'utilise pas
et n'a pas de dependance de generation. Il est produit par le projet, pas par NSO.

Regeneration des messages (a refaire quand `crates/nos-compat/proto/pont_python.proto` change) :

    protoc -I crates/nos-compat/proto --python_out=crates/nos-compat/python/ncs/_proto \
        crates/nos-compat/proto/pont_python.proto

Ce fichier-ci ne se regenere pas : il suffit que le tableau `_RPC` ci-dessous liste les memes
appels, dans le meme ordre, que le bloc `service Serveur` du `.proto` (meme nom, meme type de
requete, meme type de reponse, `flux` pour un appel en flux). La coherence se controle avec
`_verifier_coherence()`, qui compare `_RPC` au descripteur de `pont_python_pb2`.

Statut : J6 (WP602 contrat, WP613 ne le modifie que si le `.proto` change). Exigence : BRIEF-PROD-1.
"""

import grpc

from ncs._proto import pont_python_pb2 as _pb

_SERVICE = "nos.pont.v1.Serveur"

# (nom, type de requete, type de reponse, "unaire" ou "flux")
_RPC = (
    ("Bonjour", "BonjourDemande", "BonjourReponse", "unaire"),
    ("Rappels", "MessageVm", "MessageServeur", "flux"),
    ("EnregistrerPoint", "EnregistrerPointDemande", "EnregistrerPointReponse", "unaire"),
    ("EtatComposant", "EtatComposantDemande", "EtatComposantReponse", "unaire"),
    ("OuvrirSession", "OuvrirSessionDemande", "OuvrirSessionReponse", "unaire"),
    ("FermerSession", "FermerSessionDemande", "FermerSessionReponse", "unaire"),
    ("OuvrirTransaction", "OuvrirTransactionDemande", "OuvrirTransactionReponse", "unaire"),
    ("FermerTransaction", "FermerTransactionDemande", "FermerTransactionReponse", "unaire"),
    ("Lire", "LireDemande", "LireReponse", "unaire"),
    ("Ecrire", "EcrireDemande", "EcrireReponse", "unaire"),
    ("Creer", "CreerDemande", "CreerReponse", "unaire"),
    ("Supprimer", "SupprimerDemande", "SupprimerReponse", "unaire"),
    ("Existe", "ExisteDemande", "ExisteReponse", "unaire"),
    ("ListerCles", "ListerClesDemande", "ListerClesReponse", "unaire"),
    ("Schema", "SchemaDemande", "SchemaReponse", "unaire"),
    ("AppliquerTemplate", "AppliquerTemplateDemande", "AppliquerTemplateReponse", "unaire"),
    ("Valider", "ValiderDemande", "ValiderReponse", "unaire"),
    ("Appliquer", "AppliquerDemande", "AppliquerReponse", "unaire"),
    ("Abandonner", "AbandonnerDemande", "AbandonnerReponse", "unaire"),
    ("Journal", "JournalDemande", "JournalReponse", "unaire"),
)


def _verifier_coherence():
    """Leve `AssertionError` si `_RPC` ne correspond pas au service du descripteur."""
    service = _pb.DESCRIPTOR.services_by_name["Serveur"]
    attendu = [
        (m.name, m.input_type.name, m.output_type.name,
         "flux" if (m.client_streaming or m.server_streaming) else "unaire")
        for m in service.methods
    ]
    assert attendu == list(_RPC), "talons gRPC en retard sur le .proto"
    return True


class ServeurStub(object):
    """Client du service : une methode appelable par RPC, creee sur un canal `grpc.Channel`."""

    def __init__(self, channel):
        for nom, requete, reponse, genre in _RPC:
            chemin = "/%s/%s" % (_SERVICE, nom)
            ser = getattr(_pb, requete).SerializeToString
            des = getattr(_pb, reponse).FromString
            if genre == "flux":
                appel = channel.stream_stream(chemin, request_serializer=ser, response_deserializer=des)
            else:
                appel = channel.unary_unary(chemin, request_serializer=ser, response_deserializer=des)
            setattr(self, nom, appel)


class ServeurServicer(object):
    """Base d'un serveur du service (faux serveur des tests) : chaque methode repond UNIMPLEMENTED."""

    def Bonjour(self, request, context):
        """Appel `Bonjour` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Rappels(self, request_iterator, context):
        """Appel `Rappels` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def EnregistrerPoint(self, request, context):
        """Appel `EnregistrerPoint` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def EtatComposant(self, request, context):
        """Appel `EtatComposant` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def OuvrirSession(self, request, context):
        """Appel `OuvrirSession` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def FermerSession(self, request, context):
        """Appel `FermerSession` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def OuvrirTransaction(self, request, context):
        """Appel `OuvrirTransaction` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def FermerTransaction(self, request, context):
        """Appel `FermerTransaction` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Lire(self, request, context):
        """Appel `Lire` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Ecrire(self, request, context):
        """Appel `Ecrire` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Creer(self, request, context):
        """Appel `Creer` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Supprimer(self, request, context):
        """Appel `Supprimer` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Existe(self, request, context):
        """Appel `Existe` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def ListerCles(self, request, context):
        """Appel `ListerCles` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Schema(self, request, context):
        """Appel `Schema` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def AppliquerTemplate(self, request, context):
        """Appel `AppliquerTemplate` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Valider(self, request, context):
        """Appel `Valider` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Appliquer(self, request, context):
        """Appel `Appliquer` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Abandonner(self, request, context):
        """Appel `Abandonner` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")

    def Journal(self, request, context):
        """Appel `Journal` : a surcharger."""
        context.set_code(grpc.StatusCode.UNIMPLEMENTED)
        context.set_details("methode non implementee")
        raise NotImplementedError("methode non implementee")


def add_ServeurServicer_to_server(servicer, server):
    """Branche `servicer` sur `server` (un `grpc.Server`) avec un gestionnaire generique."""
    gestionnaires = {}
    for nom, requete, reponse, genre in _RPC:
        des = getattr(_pb, requete).FromString
        ser = getattr(_pb, reponse).SerializeToString
        fabrique = grpc.stream_stream_rpc_method_handler if genre == "flux" else grpc.unary_unary_rpc_method_handler
        gestionnaires[nom] = fabrique(getattr(servicer, nom), request_deserializer=des, response_serializer=ser)
    generique = grpc.method_handlers_generic_handler(_SERVICE, gestionnaires)
    server.add_generic_rpc_handlers((generique,))
