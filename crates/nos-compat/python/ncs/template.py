"""Application de templates depuis un rappel de service.

Reproduit les noms publics de `ncs.template` pour la compatibilite avec les paquets NSO
(BRIEF-JUR-4) ; tout le texte est ecrit par le projet. L'application passe par l'appel
`AppliquerTemplate` du pont.

Contrat de WP602 ; corps ecrits par WP615.
"""

import re as _re

from ncs import _pont

__all__ = ["Template", "Variables"]


class Template(object):
    """Applique des templates dans le contexte d'un noeud de service.

    Le premier argument est le noeud `service` d'un rappel de creation (ou tout noeud `maagic`
    rattache a une transaction, sauf `Root`). Avec une `ncs.maapi.Transaction`, `path` est
    obligatoire ; sans lui, `Error`. Le contexte de l'application est le chemin de ce noeud.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-01, NSO-TEMPLATE-API-04. Voir fiche `ncs.template`, classe `Template`.
    """

    def __init__(self, service, path=None):
        from ncs.maagic import Node, Root, get_node_path, get_trans
        from ncs.maapi import Transaction

        if isinstance(service, Root):
            raise ValueError("Template : la racine ne peut pas servir de contexte")
        if isinstance(service, Transaction):
            if path is None:
                raise ValueError("Template : un chemin est requis pour une transaction")
            self._transaction = service
            self._path = str(path)
        elif isinstance(service, Node):
            self._transaction = get_trans(service)
            self._path = str(get_node_path(service))
        else:
            raise TypeError("Template : le contexte doit être un noeud maagic ou une transaction")
        if not self._path or self._path == "/":
            raise ValueError("Template : le chemin de contexte doit désigner un noeud")

    def apply(self, name, vars=None, flags=0):
        """Applique le template `name` (nom sans `.xml`) avec des variables facultatives.

        `vars` est un objet `Variables` ; `flags` est transmis tel quel au serveur (sens a observer).

        Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-02, NSO-TEMPLATE-API-04. Voir fiche `ncs.template`, methode `Template.apply`.
        """
        if not isinstance(name, str) or not name or ".xml" in name:
            raise ValueError("Template.apply : nom de template invalide")
        if not isinstance(flags, int) or isinstance(flags, bool) or flags < 0:
            raise ValueError("Template.apply : flags doit être un entier positif ou nul")
        from ncs import _pont
        from ncs import maapi

        variables = [] if vars is None else vars
        if not isinstance(variables, (list, tuple)):
            raise TypeError("Template.apply : vars doit être une liste de couples")
        transaction = self._transaction
        if transaction is None:
            raise ValueError("Template.apply : transaction absente")
        transaction.maapi.apply_template(transaction.th, name, self._path, variables, flags)


class Variables(list):
    """Liste de couples (nom, valeur) a passer a `Template.apply` ; se comporte comme une liste.

    Les methodes de liste (`append`, `extend`, `insert`, `pop`, `sort`, ...) sont celles de
    `list` ; l'ordre est conserve a la transmission.

    Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-05. Voir fiche `ncs.template`, classe `Variables`.
    """

    def __init__(self, init=None):
        super().__init__([] if init is None else init)

    def add(self, name, value):
        """Ajoute une variable (texte, entier ou booleen) mise en litteral XPath valide.

        Sans guillemet dans la valeur : entre apostrophes ; avec des apostrophes seulement : entre
        guillemets doubles ; avec des guillemets doubles seulement : entre apostrophes ; avec les
        deux : expression `concat()`.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-03, NSO-PYAPI-TEMPLATE-04. Voir fiche `ncs.template`, methode `Variables.add`.
        """
        if isinstance(value, bool):
            literal = "'true'" if value else "'false'"
        elif isinstance(value, (int, float)):
            literal = "'" + str(value) + "'"
        else:
            value = str(value)
            if "'" not in value:
                literal = "'" + value + "'"
            elif '"' not in value:
                literal = '"' + value + '"'
            else:
                parts = _re.split("(['\"])", value)
                terms = []
                for part in parts:
                    if not part:
                        continue
                    if part == "'":
                        terms.append('"\'"')
                    elif part == '"':
                        terms.append("'\"'")
                    else:
                        terms.append("'" + part + "'")
                literal = "concat(" + ", ".join(terms) + ")"
        self.append((str(name), literal))

    def add_plain(self, name, value):
        """Ajoute une variable telle quelle : l'appelant gere les guillemets.

        Statut : J6 (WP615). Exigence : NSO-PYAPI-TEMPLATE-05. Voir fiche `ncs.template`, methode `Variables.add_plain`.
        """
        self.append((str(name), value))
