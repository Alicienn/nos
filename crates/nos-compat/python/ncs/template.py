"""Application de templates depuis un rappel de service.

Reproduit les noms publics de `ncs.template` pour la compatibilite avec les paquets NSO
(BRIEF-JUR-4) ; tout le texte est ecrit par le projet. L'application passe par l'appel
`AppliquerTemplate` du pont.

Contrat de WP602 ; corps ecrits par WP615.
"""

__all__ = ["Template", "Variables"]


class Template(object):
    """Applique des templates dans le contexte d'un noeud de service.

    Le premier argument est le noeud `service` d'un rappel de creation (ou tout noeud `maagic`
    rattache a une transaction, sauf `Root`). Avec une `ncs.maapi.Transaction`, `path` est
    obligatoire ; sans lui, `Error`. Le contexte de l'application est le chemin de ce noeud.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-01, NSO-TEMPLATE-API-04. Voir fiche `ncs.template`, classe `Template`.
    """

    def __init__(self, service, path=None):
        raise NotImplementedError("WP615")

    def apply(self, name, vars=None, flags=0):
        """Applique le template `name` (nom sans `.xml`) avec des variables facultatives.

        `vars` est un objet `Variables` ; `flags` est transmis tel quel au serveur (sens a observer).

        Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-02, NSO-TEMPLATE-API-04. Voir fiche `ncs.template`, methode `Template.apply`.
        """
        raise NotImplementedError("WP615")


class Variables(list):
    """Liste de couples (nom, valeur) a passer a `Template.apply` ; se comporte comme une liste.

    Les methodes de liste (`append`, `extend`, `insert`, `pop`, `sort`, ...) sont celles de
    `list` ; l'ordre est conserve a la transmission.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-05. Voir fiche `ncs.template`, classe `Variables`.
    """

    def __init__(self, init=None):
        raise NotImplementedError("WP615")

    def add(self, name, value):
        """Ajoute une variable (texte, entier ou booleen) mise en litteral XPath valide.

        Sans guillemet dans la valeur : entre apostrophes ; avec des apostrophes seulement : entre
        guillemets doubles ; avec des guillemets doubles seulement : entre apostrophes ; avec les
        deux : expression `concat()`.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-04. Voir fiche `ncs.template`, methode `Variables.add`.
        """
        raise NotImplementedError("WP615")

    def add_plain(self, name, value):
        """Ajoute une variable telle quelle : l'appelant gere les guillemets.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-05. Voir fiche `ncs.template`, methode `Variables.add_plain`.
        """
        raise NotImplementedError("WP615")
