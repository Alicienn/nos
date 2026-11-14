"""Interface de haut niveau pour ouvrir des sessions et des transactions sur le serveur.

Reproduit les noms publics de `ncs.maapi` pour la compatibilite avec les paquets NSO
(BRIEF-JUR-4) ; tout le texte est ecrit par le projet. Ici, une connexion n'est pas une socket
vers un demon : c'est un appel gRPC vers le pont (adresse dans `NOS_PONT_ADRESSE`). Les
parametres `ip`, `port` et `path` sont acceptes et ignores.

Contrat de WP602 ; corps ecrits par WP613. Les noms marques `squelette` levent
`NotImplementedError` avec un message se terminant par `non pris en charge par NOS`.
"""

from ncs import _pont

__all__ = [
    "ConflictError",
    "CommitParams",
    "Key",
    "Maapi",
    "Session",
    "Transaction",
    "connect",
    "retry_on_conflict",
    "single_read_trans",
    "single_write_trans",
]

# Constantes d'interface (faits d'interoperabilite). Hors `__all__` : elles ne comptent pas parmi
# les noms publics valides, mais un paquet client peut les lire (`ncs.maapi.MOVE_FIRST`).
LOAD_SCHEMAS_LOAD = True
LOAD_SCHEMAS_SKIP = False
LOAD_SCHEMAS_RELOAD = 2

FLAG_HINT_BULK = 1
FLAG_NO_DEFAULTS = 2
FLAG_CONFIG_ONLY = 4
FLAG_HIDE_INACTIVE = 8
FLAG_NO_CONFIG_CACHE = 16
FLAG_CONFIG_CACHE_ONLY = 32
FLAG_DELAYED_WHEN = 64
FLAG_HIDE_ALL_HIDEGROUPS = 256
FLAG_SKIP_SUBSCRIBERS = 512

MOVE_FIRST = 1
MOVE_BEFORE = 2
MOVE_AFTER = 3
MOVE_LAST = 4


class ConflictError(Exception):
    """Levee quand le serveur refuse une transaction a cause d'un conflit avec une autre.

    La transaction conflictuelle doit etre jetee en entier ; `retry_on_conflict` et
    `Maapi.run_with_retry` la rejouent dans une transaction neuve. NOM PROVISOIRE (le nom exact
    que compatibility target leve est a observer : scenario S17 de WP619T, etiquette `interop`) ;
    l'attribut `message` garde le texte du serveur.

    Statut : J6 (WP602, complet). Exigence : NSO-PYAPI-MAAPI-06. Voir fiche `ncs.maapi`, fonction `retry_on_conflict`.
    """

    def __init__(self, message="conflit de transaction", path=None):
        Exception.__init__(self, message)
        self.message = message
        self.path = path

    def __str__(self):
        return self.message


def connect(ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc"):
    """Ouvre la connexion vers le pont et rend un objet de connexion opaque.

    Les trois parametres sont acceptes pour la compatibilite et n'ont aucun effet : l'adresse
    vient de `NOS_PONT_ADRESSE`. L'objet rendu est accepte par `Maapi(msock=...)`.

    Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-01. Voir fiche `ncs.maapi`, fonction `connect`.
    """
    raise NotImplementedError("WP613")


def retry_on_conflict(retries=10, log=None):
    """Decorateur : rejoue la fonction decoree si elle echoue sur un conflit de transaction.

    La fonction doit ouvrir sa propre transaction a chaque appel. Apres `retries` reprises, le
    dernier `ConflictError` remonte ; toute autre exception remonte aussitot. `log`, s'il est
    fourni, recoit une ligne par conflit.

    Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-06. Voir fiche `ncs.maapi`, fonction `retry_on_conflict`.
    """
    raise NotImplementedError("WP613")


def single_read_trans(user, context, groups=[], db=2, ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc", src_ip="127.0.0.1", src_port=0, proto=1, vendor=None, product=None, version=None, client_id=None, load_schemas=True, flags=0):
    """Gestionnaire de contexte : connexion, session et transaction de LECTURE en une etape.

    Rend l'objet `Transaction` ; a la sortie du bloc `with`, la transaction puis la session sont
    fermees. Toute ecriture dans cette transaction est refusee. La liste `groups` ne doit jamais
    etre modifiee.

    Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-03. Voir fiche `ncs.maapi`, fonction `single_read_trans`.
    """
    raise NotImplementedError("WP613")


def single_write_trans(user, context, groups=[], db=2, ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc", src_ip="127.0.0.1", src_port=0, proto=1, vendor=None, product=None, version=None, client_id=None, load_schemas=True, flags=0):
    """Gestionnaire de contexte : connexion, session et transaction de LECTURE-ECRITURE en une etape.

    Rend l'objet `Transaction` ; l'appelant doit appeler `apply()` pour valider ; a la sortie du
    bloc `with`, la transaction puis la session sont fermees (sans `apply`, rien n'est garde).

    Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-03. Voir fiche `ncs.maapi`, fonction `single_write_trans`.
    """
    raise NotImplementedError("WP613")


class Key(object):
    """Aide au formatage d'une cle de liste en texte de chemin.

    Accepte une chaine ou une suite de chaines (une par cle) ; `str()` rend la forme de chemin
    `{a b}` (valeur entre guillemets doubles si elle contient une espace ou une accolade).

    Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maapi`, classe `Key`.
    """

    def __init__(self, key, enum_cs_nodes=None):
        raise NotImplementedError("WP613")

    def __str__(self):
        """Rend la cle sous forme de segment de chemin.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAGIC-09. Voir fiche `ncs.maapi`, classe `Key`.
        """
        raise NotImplementedError("WP613")


class CommitParams(object):
    """Parametres d'un commit, regles par des methodes chainables puis passes a `apply_params`.

    Le pont transmet le dry-run (formats natif, xml, cli), le commentaire, l'etiquette (`label`),
    l'absence de validation et `no_networking` (champs de `ParametresCommit`). Le client les
    envoie tels quels, sans avertissement ni refus de sa part : c'est le serveur qui decide. Si
    le serveur ne sait pas faire `no_networking`, il refuse avec le code "non supporte" et
    l'erreur devient `NotImplementedError` ; il ne pousse jamais vers les equipements quand meme.
    Une option que le pont ne transmet pas (les options de file de commit, par exemple) reste un
    squelette. Les methodes de lecture rendent ce qui a ete regle.

    Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, classe `CommitParams`.
    """

    def __init__(self, result=None):
        raise NotImplementedError("WP613")

    def comment(self, comment):
        """Regle le commentaire du commit ; rend l'objet.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.comment`.
        """
        raise NotImplementedError("WP613")

    def label(self, label):
        """Regle l'etiquette du commit ; rend l'objet ; transmise au serveur (`ParametresCommit.label`).

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.label`.
        """
        raise NotImplementedError("WP613")

    def dry_run_native(self):
        """Demande un dry-run au format natif de l'equipement ; rend l'objet.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.dry_run_native`.
        """
        raise NotImplementedError("WP613")

    def dry_run_xml(self):
        """Demande un dry-run au format XML ; rend l'objet.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.dry_run_xml`.
        """
        raise NotImplementedError("WP613")

    def dry_run_cli(self):
        """Demande un dry-run au format CLI ; rend l'objet.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.dry_run_cli`.
        """
        raise NotImplementedError("WP613")

    def no_networking(self):
        """Demande de ne pas toucher aux equipements ; rend l'objet ; transmise au serveur (`ParametresCommit.no_networking`), qui la refuse s'il ne sait pas la tenir.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.no_networking`.
        """
        raise NotImplementedError("WP613")

    def is_dry_run(self):
        """Dit si un dry-run a ete demande.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.is_dry_run`.
        """
        raise NotImplementedError("WP613")

    def is_no_networking(self):
        """Dit si `no_networking` a ete demande.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.is_no_networking`.
        """
        raise NotImplementedError("WP613")

    def get_dry_run_outformat(self):
        """Rend le format de dry-run regle, ou `None`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_dry_run_outformat`.
        """
        raise NotImplementedError("WP613")

    def get_comment(self):
        """Rend le commentaire regle, ou `None`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_comment`.
        """
        raise NotImplementedError("WP613")

    def get_label(self):
        """Rend l'etiquette reglee, ou `None`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_label`.
        """
        raise NotImplementedError("WP613")

    # Reglages et lectures sans effet en J6 : squelettes.

    def commit_queue_async(self):
        """File d'attente de commit asynchrone.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.commit_queue_async`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.commit_queue_async")

    def commit_queue_atomic(self):
        """File d'attente de commit atomique.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.commit_queue_atomic`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.commit_queue_atomic")

    def commit_queue_block_others(self):
        """File d'attente de commit bloquant les autres.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.commit_queue_block_others`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.commit_queue_block_others")

    def commit_queue_bypass(self):
        """Contournement de la file d'attente de commit.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.commit_queue_bypass`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.commit_queue_bypass")

    def commit_queue_error_option(self, error_option):
        """Option d'erreur de la file d'attente de commit.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.commit_queue_error_option`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.commit_queue_error_option")

    def commit_queue_lock(self):
        """Verrou de la file d'attente de commit.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.commit_queue_lock`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.commit_queue_lock")

    def commit_queue_non_atomic(self):
        """File d'attente de commit non atomique.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.commit_queue_non_atomic`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.commit_queue_non_atomic")

    def commit_queue_sync(self, timeout=None):
        """File d'attente de commit synchrone.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.commit_queue_sync`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.commit_queue_sync")

    def confirm_network_state(self):
        """Confirmation de l'etat du reseau.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.confirm_network_state`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.confirm_network_state")

    def confirm_network_state_mode(self, mode):
        """Mode de confirmation de l'etat du reseau.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.confirm_network_state_mode`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.confirm_network_state_mode")

    def confirm_network_state_re_deploy_all(self):
        """Confirmation avec redeploiement complet.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.confirm_network_state_re_deploy_all`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.confirm_network_state_re_deploy_all")

    def confirm_network_state_re_evaluate_policies(self):
        """Confirmation avec reevaluation des politiques.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.confirm_network_state_re_evaluate_policies`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.confirm_network_state_re_evaluate_policies")

    def confirm_network_state_scope(self, scope):
        """Portee de la confirmation de l'etat du reseau.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.confirm_network_state_scope`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.confirm_network_state_scope")

    def dry_run_cli_c(self):
        """Dry-run au format CLI de style C.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.dry_run_cli_c`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.dry_run_cli_c")

    def dry_run_cli_c_reverse(self):
        """Dry-run inverse au format CLI de style C.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.dry_run_cli_c_reverse`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.dry_run_cli_c_reverse")

    def dry_run_native_reverse(self):
        """Dry-run inverse au format natif.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.dry_run_native_reverse`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.dry_run_native_reverse")

    def no_deploy(self):
        """Ne pas deployer les services.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.no_deploy`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.no_deploy")

    def no_lsa(self):
        """Ne pas utiliser l'architecture LSA.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.no_lsa`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.no_lsa")

    def no_out_of_sync_check(self):
        """Ne pas controler la synchronisation des equipements.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.no_out_of_sync_check`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.no_out_of_sync_check")

    def no_overwrite(self, scope):
        """Refuser d'ecraser des changements concurrents.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.no_overwrite`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.no_overwrite")

    def no_revision_drop(self):
        """Ne pas ignorer les revisions de modules.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.no_revision_drop`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.no_revision_drop")

    def reconcile_attach_non_service_config(self):
        """Reconciliation : rattacher la configuration hors service.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.reconcile_attach_non_service_config`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.reconcile_attach_non_service_config")

    def reconcile_detach_non_service_config(self):
        """Reconciliation : detacher la configuration hors service.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.reconcile_detach_non_service_config`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.reconcile_detach_non_service_config")

    def reconcile_discard_non_service_config(self):
        """Reconciliation : jeter la configuration hors service.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.reconcile_discard_non_service_config`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.reconcile_discard_non_service_config")

    def reconcile_keep_non_service_config(self):
        """Reconciliation : garder la configuration hors service.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.reconcile_keep_non_service_config`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.reconcile_keep_non_service_config")

    def set_dry_run_outformat(self, outformat):
        """Regle le format de dry-run par une valeur d'enumeration.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.set_dry_run_outformat`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.set_dry_run_outformat")

    def set_reconcile_exclude_paths(self, xpaths):
        """Chemins exclus de la reconciliation.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.set_reconcile_exclude_paths`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.set_reconcile_exclude_paths")

    def set_reconcile_include_paths(self, xpaths):
        """Chemins inclus dans la reconciliation.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.set_reconcile_include_paths`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.set_reconcile_include_paths")

    def trace_id(self, trace_id):
        """Identifiant de trace du commit.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.trace_id`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.trace_id")

    def use_lsa(self):
        """Utiliser l'architecture LSA.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.use_lsa`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.use_lsa")

    def with_service_meta_data(self):
        """Inclure les metadonnees de service.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.with_service_meta_data`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.with_service_meta_data")

    def get_commit_queue_error_option(self):
        """Lecture : option d'erreur de la file de commit.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_commit_queue_error_option`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.get_commit_queue_error_option")

    def get_commit_queue_sync_timeout(self):
        """Lecture : delai de la file de commit synchrone.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_commit_queue_sync_timeout`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.get_commit_queue_sync_timeout")

    def get_confirm_network_state_mode(self):
        """Lecture : mode de confirmation de l'etat du reseau.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_confirm_network_state_mode`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.get_confirm_network_state_mode")

    def get_confirm_network_state_scope(self):
        """Lecture : portee de la confirmation de l'etat du reseau.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_confirm_network_state_scope`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.get_confirm_network_state_scope")

    def get_no_overwrite_scope(self):
        """Lecture : portee de `no_overwrite`.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_no_overwrite_scope`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.get_no_overwrite_scope")

    def get_tagvalues(self):
        """Lecture : valeurs etiquetees du resultat.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_tagvalues`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.get_tagvalues")

    def get_trace_id(self):
        """Lecture : identifiant de trace du commit.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `CommitParams.get_trace_id`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.CommitParams.get_trace_id")


class Session(object):
    """Session utilisateur ouverte sur une connexion `Maapi` ; gestionnaire de contexte.

    Le constructeur ouvre la session (appel `OuvrirSession`) ; `close()` ou la sortie du bloc
    `with` la ferme. Attribut `usid` : identifiant de la session rendu par le serveur.

    Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, classe `Session`.
    """

    def __init__(self, maapi, user, context, groups=[], src_ip="127.0.0.1", src_port=0, proto=1, vendor=None, product=None, version=None, client_id=None, path="/tmp/nso/nso-ipc"):
        raise NotImplementedError("WP613")

    def close(self):
        """Ferme la session utilisateur.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, methode `Session.close`.
        """
        raise NotImplementedError("WP613")

    def __enter__(self):
        """Entree du bloc `with` : rend la session.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, classe `Session`.
        """
        raise NotImplementedError("WP613")

    def __exit__(self, exc_type, exc_value, traceback):
        """Sortie du bloc `with` : ferme la session sans masquer l'exception.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, classe `Session`.
        """
        raise NotImplementedError("WP613")


class Transaction(object):
    """Une transaction ouverte sur le serveur ; gestionnaire de contexte (`finish()` a la sortie).

    Attributs `maapi` (l'objet `Maapi`) et `th` (identifiant de la transaction). Sans `th`, une
    transaction neuve est ouverte sur la base `db` ; `rw` vaut `ncs.READ` ou `ncs.READ_WRITE`.
    Une transaction rattachee a celle d'un rappel de service ne peut ni etre appliquee ni
    abandonnee en J6 (le serveur la commande).

    Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04, NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, classe `Transaction`.
    """

    def __init__(self, maapi, th=None, rw=None, db=2, vendor=None, product=None, version=None, client_id=None):
        raise NotImplementedError("WP613")

    def get_elem(self, path):
        """Lit une valeur ; le chemin est transmis tel quel ; rend un objet compatible `str`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.get_elem`.
        """
        raise NotImplementedError("WP613")

    def set_elem(self, value, path):
        """Ecrit une valeur (convertie en texte) a un chemin.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.set_elem`.
        """
        raise NotImplementedError("WP613")

    def set_elem2(self, strval, path):
        """Ecrit une valeur deja en texte a un chemin.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.set_elem2`.
        """
        raise NotImplementedError("WP613")

    def create(self, path):
        """Cree un element (entree de liste, conteneur de presence) ; erreur s'il existe.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.create`.
        """
        raise NotImplementedError("WP613")

    def delete(self, path):
        """Supprime un element ; erreur s'il n'existe pas.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.delete`.
        """
        raise NotImplementedError("WP613")

    def exists(self, path):
        """Rend `True` si le chemin existe, sinon `False`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-07. Voir fiche `ncs.maapi`, methode `Maapi.exists`.
        """
        raise NotImplementedError("WP613")

    def safe_create(self, path):
        """Cree l'element seulement s'il n'existe pas ; aucune erreur sinon.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-07. Voir fiche `ncs.maapi`, methode `Maapi.safe_create`.
        """
        raise NotImplementedError("WP613")

    def safe_delete(self, path):
        """Supprime l'element seulement s'il existe ; aucune erreur sinon.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-07. Voir fiche `ncs.maapi`, methode `Maapi.safe_delete`.
        """
        raise NotImplementedError("WP613")

    def safe_get_elem(self, path):
        """Lit une valeur ; rend `None` quand elle n'existe pas.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-07. Voir fiche `ncs.maapi`, methode `Maapi.safe_get_elem`.
        """
        raise NotImplementedError("WP613")

    def apply_template(self, name, path, vars=None, flags=0):
        """Applique le template `name` au chemin donne (variables : `ncs.template.Variables`).

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-09. Voir fiche `ncs.maapi`, methode `Maapi.apply_template`.
        """
        raise NotImplementedError("WP613")

    def apply(self, keep_open=True, flags=0):
        """Valide puis applique la transaction ; en cas d'erreur de validation, elle reste ouverte.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, methode `Transaction.apply`.
        """
        raise NotImplementedError("WP613")

    def apply_params(self, keep_open=True, params=None):
        """Comme `apply`, avec un objet `CommitParams` ; rend un dictionnaire pour un dry-run.

        Le dictionnaire du dry-run porte la cle `dry-run` et le detail par equipement.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-05, NSO-PYAPI-MAAPI-14. Voir fiche `ncs.maapi`, methode `Transaction.apply_params`.
        """
        raise NotImplementedError("WP613")

    def get_params(self):
        """Rend un objet `CommitParams` neuf, pret a etre regle.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, methode `Transaction.get_params`.
        """
        raise NotImplementedError("WP613")

    def validate(self, unlock, forcevalidation=False):
        """Valide la transaction sans l'appliquer ; leve une erreur si la validation echoue.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, methode `Transaction.validate`.
        """
        raise NotImplementedError("WP613")

    def prepare(self, flags=0):
        """Prepare la transaction (premiere phase du commit en deux temps).

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, methode `Transaction.prepare`.
        """
        raise NotImplementedError("WP613")

    def commit(self):
        """Termine un commit prepare (seconde phase).

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, methode `Transaction.commit`.
        """
        raise NotImplementedError("WP613")

    def finish(self):
        """Ferme la transaction sans rien appliquer de plus (appel `FermerTransaction`).

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, methode `Transaction.finish`.
        """
        raise NotImplementedError("WP613")

    def abort(self):
        """Abandonne les changements de la transaction.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, methode `Transaction.abort`.
        """
        raise NotImplementedError("WP613")

    def __enter__(self):
        """Entree du bloc `with` : rend la transaction.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, classe `Transaction`.
        """
        raise NotImplementedError("WP613")

    def __exit__(self, exc_type, exc_value, traceback):
        """Sortie du bloc `with` : appelle `finish()` sans masquer l'exception.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, classe `Transaction`.
        """
        raise NotImplementedError("WP613")

    def hide_group(self, group_name):
        """Cache un groupe de masquage.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, methode `Transaction.hide_group`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Transaction.hide_group")

    def unhide_group(self, group_name):
        """Montre un groupe de masquage.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-05. Voir fiche `ncs.maapi`, methode `Transaction.unhide_group`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Transaction.unhide_group")

    def start_progress_span(self, msg, verbosity=0, attrs=None, links=None, path=None):
        """Ouvre un intervalle de progression.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Transaction.start_progress_span`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Transaction.start_progress_span")

    def end_progress_span(self, *args):
        """Ferme un intervalle de progression.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Transaction.end_progress_span`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Transaction.end_progress_span")

    def progress_info(self, msg, verbosity=0, attrs=None, links=None, path=None):
        """Emet un evenement de progression.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Transaction.progress_info`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Transaction.progress_info")


class Maapi(object):
    """Connexion vers le serveur (ici : le pont gRPC) ; gestionnaire de contexte.

    `ip`, `port` et `path` sont acceptes et sans effet ; `msock` accepte l'objet rendu par
    `connect()`. `load_schemas` vaut `LOAD_SCHEMAS_LOAD`, `LOAD_SCHEMAS_SKIP` ou
    `LOAD_SCHEMAS_RELOAD` ; un rechargement invalide les objets `maagic` deja construits. Sans
    `NOS_PONT_ADRESSE`, l'erreur nomme la variable.

    Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-01. Voir fiche `ncs.maapi`, classe `Maapi`.
    """

    def __init__(self, ip="127.0.0.1", port=None, path="/tmp/nso/nso-ipc", load_schemas=True, msock=None):
        raise NotImplementedError("WP613")

    def __enter__(self):
        """Entree du bloc `with` : rend la connexion.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, classe `Maapi`.
        """
        raise NotImplementedError("WP613")

    def __exit__(self, exc_type, exc_value, traceback):
        """Sortie du bloc `with` : appelle `close()`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, classe `Maapi`.
        """
        raise NotImplementedError("WP613")

    def close(self):
        """Termine la session en cours et ferme la connexion.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, methode `Maapi.close`.
        """
        raise NotImplementedError("WP613")

    def start_user_session(self, user, context, groups=[], src_ip="127.0.0.1", src_port=0, proto=1, vendor=None, product=None, version=None, client_id=None, path="/tmp/nso/nso-ipc"):
        """Ouvre une session utilisateur (appel `OuvrirSession`) ; rend son identifiant.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, methode `Maapi.start_user_session`.
        """
        raise NotImplementedError("WP613")

    def end_user_session(self):
        """Ferme la session utilisateur courante.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-02. Voir fiche `ncs.maapi`, classe `Session`.
        """
        raise NotImplementedError("WP613")

    def start_trans(self, rw, db=2, usid=0, flags=0, vendor=None, product=None, version=None, client_id=None):
        """Ouvre une transaction sur une base ; rend un objet `Transaction`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.start_trans`.
        """
        raise NotImplementedError("WP613")

    def start_read_trans(self, db=2, usid=0, flags=0, vendor=None, product=None, version=None, client_id=None):
        """Raccourci de `start_trans` pour une transaction de lecture.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.start_read_trans`.
        """
        raise NotImplementedError("WP613")

    def start_write_trans(self, db=2, usid=0, flags=0, vendor=None, product=None, version=None, client_id=None):
        """Raccourci de `start_trans` pour une transaction de lecture-ecriture.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.start_write_trans`.
        """
        raise NotImplementedError("WP613")

    def run_with_retry(self, fun, max_num_retries=10, commit_params=None, usid=0, flags=0, vendor=None, product=None, version=None, client_id=None):
        """Execute `fun(transaction)` dans une transaction neuve, rejouee seulement sur conflit.

        Valide si `fun` rend `True`, abandonne sinon ; rend un booleen. Une exception de `fun`
        remonte sans reprise ; au-dela de `max_num_retries`, le dernier conflit est leve.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-06. Voir fiche `ncs.maapi`, methode `Maapi.run_with_retry`.
        """
        raise NotImplementedError("WP613")

    def get_elem(self, th, path):
        """Lit une valeur dans la transaction `th` ; rend un objet compatible `str`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.get_elem`.
        """
        raise NotImplementedError("WP613")

    def set_elem(self, th, value, path):
        """Ecrit une valeur (convertie en texte) dans la transaction `th`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.set_elem`.
        """
        raise NotImplementedError("WP613")

    def set_elem2(self, th, strval, path):
        """Ecrit une valeur deja en texte dans la transaction `th`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.set_elem2`.
        """
        raise NotImplementedError("WP613")

    def create(self, th, path):
        """Cree un element dans la transaction `th`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.create`.
        """
        raise NotImplementedError("WP613")

    def delete(self, th, path):
        """Supprime un element dans la transaction `th`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.delete`.
        """
        raise NotImplementedError("WP613")

    def exists(self, th, path):
        """Rend `True` si le chemin existe dans la transaction `th`.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-07. Voir fiche `ncs.maapi`, methode `Maapi.exists`.
        """
        raise NotImplementedError("WP613")

    def safe_create(self, th, path):
        """Cree l'element seulement s'il n'existe pas.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-07. Voir fiche `ncs.maapi`, methode `Maapi.safe_create`.
        """
        raise NotImplementedError("WP613")

    def safe_delete(self, th, path):
        """Supprime l'element seulement s'il existe.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-07. Voir fiche `ncs.maapi`, methode `Maapi.safe_delete`.
        """
        raise NotImplementedError("WP613")

    def safe_get_elem(self, th, path):
        """Lit une valeur ; rend `None` quand elle n'existe pas.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-07. Voir fiche `ncs.maapi`, methode `Maapi.safe_get_elem`.
        """
        raise NotImplementedError("WP613")

    def apply_template(self, th, name, path, vars=None, flags=0):
        """Applique le template `name` au chemin `path` (appel `AppliquerTemplate`).

        `vars` est un `ncs.template.Variables` ; `flags` est transmis tel quel (sens a observer).

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-09. Voir fiche `ncs.maapi`, methode `Maapi.apply_template`.
        """
        raise NotImplementedError("WP613")

    def shared_apply_template(self, th, name, path, vars=None, flags=0):
        """Variante de `apply_template` pour le code de service (memoire de service).

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-09. Voir fiche `ncs.maapi`, methode `Maapi.shared_apply_template`.
        """
        raise NotImplementedError("WP613")

    def shared_create(self, th, path, flags=0):
        """Variante de `create` pour le code de service.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-09. Voir fiche `ncs.maapi`, methode `Maapi.shared_create`.
        """
        raise NotImplementedError("WP613")

    def shared_set_elem(self, th, value, path, flags=0):
        """Variante de `set_elem` pour le code de service.

        Statut : J6 (WP613). Exigence : NSO-PYAPI-MAAPI-09. Voir fiche `ncs.maapi`, methode `Maapi.shared_set_elem`.
        """
        raise NotImplementedError("WP613")

    # Squelettes : toute la suite leve `NotImplementedError` ... "non pris en charge par NOS".

    def attach(self, ctx_or_th, hashed_ns=0, usid=0):
        """Se rattacher a une transaction existante.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-10. Voir fiche `ncs.maapi`, methode `Maapi.attach`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.attach")

    def attach_init(self):
        """Se rattacher a la transaction d'initialisation.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-10. Voir fiche `ncs.maapi`, methode `Maapi.attach_init`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.attach_init")

    def detach(self, ctx_or_th):
        """Se detacher d'une transaction.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-10. Voir fiche `ncs.maapi`, methode `Maapi.detach`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.detach")

    def authenticate(self, user, password, n, src_addr=None, src_port=None, context=None, prot=None):
        """Authentifier un utilisateur.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-11. Voir fiche `ncs.maapi`, methode `Maapi.authenticate`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.authenticate")

    def clear_read_intent(self, th):
        """Effacer les intentions de lecture.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-12. Voir fiche `ncs.maapi`, methode `Maapi.clear_read_intent`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.clear_read_intent")

    def get_read_intent(self, th):
        """Lire les intentions de lecture.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-12. Voir fiche `ncs.maapi`, methode `Maapi.get_read_intent`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.get_read_intent")

    def set_read_intent(self, th, xpath_or_xpaths):
        """Declarer des intentions de lecture.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-12. Voir fiche `ncs.maapi`, methode `Maapi.set_read_intent`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.set_read_intent")

    def cursor(self, th, path, enum_cs_nodes=None, want_values=False, secondary_index=None, xpath_expr=None):
        """Curseur de liste.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-08. Voir fiche `ncs.maapi`, methode `Maapi.cursor`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.cursor")

    def destroy_cursor(self, mc):
        """Liberer un curseur.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-08. Voir fiche `ncs.maapi`, methode `Maapi.destroy_cursor`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.destroy_cursor")

    def find_next(self, mc, type, inkeys):
        """Demarrer un curseur a une entree arbitraire.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-08. Voir fiche `ncs.maapi`, methode `Maapi.find_next`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.find_next")

    def get_next(self, mc):
        """Entree suivante d'un curseur.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-08. Voir fiche `ncs.maapi`, methode `Maapi.get_next`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.get_next")

    def get_objects(self, mc, n, nobj):
        """Lire des objets par un curseur.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-08. Voir fiche `ncs.maapi`, methode `Maapi.get_objects`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.get_objects")

    def query_free_result(self, qrs):
        """Liberer un resultat de requete.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-08. Voir fiche `ncs.maapi`, methode `Maapi.query_free_result`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.query_free_result")

    def do_display(self, th, path):
        """Test d'affichage d'un chemin.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.do_display`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.do_display")

    def get_running_db_status(self):
        """Etat de la base running.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.get_running_db_status`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.get_running_db_status")

    def get_template_variables(self, name, type_enum):
        """Variables d'un template.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-09. Voir fiche `ncs.maapi`, methode `Maapi.get_template_variables`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.get_template_variables")

    def get_trans_mode(self, th):
        """Mode (lecture ou ecriture) d'une transaction.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.get_trans_mode`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.get_trans_mode")

    def load_schemas(self, use_maapi_socket=False):
        """Charger ou recharger les schemas.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-01. Voir fiche `ncs.maapi`, methode `Maapi.load_schemas`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.load_schemas")

    def netconf_ssh_call_home(self, host, port=4334):
        """Appel NETCONF SSH call home.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.netconf_ssh_call_home`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.netconf_ssh_call_home")

    def netconf_ssh_call_home_opaque(self, host, opaque, port=4334):
        """Appel NETCONF SSH call home avec donnee opaque.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-04. Voir fiche `ncs.maapi`, methode `Maapi.netconf_ssh_call_home_opaque`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.netconf_ssh_call_home_opaque")

    def progress_info(self, msg, verbosity=0, attrs=None, links=None, path=None):
        """Evenement de progression.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.progress_info`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.progress_info")

    def start_progress_span(self, msg, verbosity=0, attrs=None, links=None, path=None):
        """Ouvrir un intervalle de progression.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.start_progress_span`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.start_progress_span")

    def end_progress_span(self, *args):
        """Fermer un intervalle de progression.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.end_progress_span`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.end_progress_span")

    def report_progress(self, th, verbosity, msg, package=None):
        """Rapport de progression.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.report_progress`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.report_progress")

    def report_progress_start(self, th, verbosity, msg, package=None):
        """Debut d'un rapport de progression.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.report_progress_start`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.report_progress_start")

    def report_progress_stop(self, th, progress, annotation=None):
        """Fin d'un rapport de progression.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.report_progress_stop`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.report_progress_stop")

    def report_service_progress(self, th, verbosity, msg, path, package=None):
        """Rapport de progression d'un service.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.report_service_progress`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.report_service_progress")

    def report_service_progress_start(self, th, verbosity, msg, path, package=None):
        """Debut d'un rapport de progression de service.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.report_service_progress_start`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.report_service_progress_start")

    def report_service_progress_stop(self, th, progress, annotation=None):
        """Fin d'un rapport de progression de service.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.report_service_progress_stop`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.report_service_progress_stop")

    def safe_get_object(self, th, n, path):
        """Lire un objet de liste sans erreur s'il est absent.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-07. Voir fiche `ncs.maapi`, methode `Maapi.safe_get_object`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.safe_get_object")

    def shared_copy_tree(self, th, from_path, to_path, flags=0):
        """Copier un arbre (variante de service).

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-09. Voir fiche `ncs.maapi`, methode `Maapi.shared_copy_tree`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.shared_copy_tree")

    def shared_insert(self, th, path, flags=0):
        """Inserer une entree (variante de service).

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-09. Voir fiche `ncs.maapi`, methode `Maapi.shared_insert`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.shared_insert")

    def shared_set_values(self, th, values, path, flags=0):
        """Ecrire plusieurs valeurs (variante de service).

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-09. Voir fiche `ncs.maapi`, methode `Maapi.shared_set_values`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.shared_set_values")

    def start_trans_in_trans(self, th, readwrite, usid=0):
        """Ouvrir une transaction dont le support est une autre transaction.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-13. Voir fiche `ncs.maapi`, methode `Maapi.start_trans_in_trans`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.start_trans_in_trans")

    def write_service_log_entry(self, path, msg, type, level):
        """Ecrire une entree du journal de service.

        Statut : squelette. Exigence : NSO-PYAPI-MAAPI-15. Voir fiche `ncs.maapi`, methode `Maapi.write_service_log_entry`.
        """
        raise _pont.non_pris_en_charge("ncs.maapi.Maapi.write_service_log_entry")
