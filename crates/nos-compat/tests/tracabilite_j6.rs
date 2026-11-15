//! Traçabilité des exigences de chargement des paquets pour J6.
//!
//! Le contrat WP601 §1 exclut explicitement la copie des paquets dans une arborescence privée.
//! Le chargeur de §3 consomme les chemins configurés et conserve ces chemins pour son rechargement
//! en cours d'exécution ; il n'implémente donc pas les comportements de copie privée ci-dessous.

// exigence-na: NSO-PKG-CHARGEMENT-01 Contrat WP601 §1 : la copie initiale dans une arborescence privée est explicitement hors contrat ; §3 charge les chemins configurés directement.
// exigence-na: NSO-PKG-CHARGEMENT-07 Contrat WP601 §1 : aucune copie privée à rafraîchir n'est prévue en J6 ; le rechargement de §3 est un rechargement en cours d'exécution, non une recopie au démarrage.
// exigence-na: NSO-PKG-CHARGEMENT-11 Contrat WP601 §1 : aucun mécanisme de copie privée n'est prévu en J6 ; §3 décrit le rechargement runtime et non la prise en compte d'un chemin copié au démarrage.
