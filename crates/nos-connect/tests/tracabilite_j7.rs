//! Justifications de non-applicabilité RFC 8639 pour le périmètre J7.

// RFC 8639 §2.3 QoS; WP702 §1 exclut explicitement DSCP, pondération et dépendances de J7.
// WP703 §2.1 décrit le gestionnaire de souscriptions dynamiques; il ne réalise pas la QoS publisher.
// exigence-na: RFC8639-2.3-MUST-1 WP702 §1 exclut le marquage DSCP des notifications de J7.
// exigence-na: RFC8639-2.3-MUST-2 WP702 §1 exclut le respect des marquages DSCP publisher de J7.
// exigence-na: RFC8639-2.3-MUST-3 WP702 §1 exclut l'ordonnancement pondéré QoS de J7.
// exigence-na: RFC8639-2.3-MUST-4 WP702 §1 exclut les dépendances de souscriptions QoS de J7.
// exigence-na: RFC8639-2.3-MUST-5 WP702 §1 exclut l'ordre des messages dépendants QoS de J7.
// exigence-na: RFC8639-2.3-MUST-6 WP702 §1 exclut le traitement des références dependency de J7.

// RFC 8639 §2.5 porte sur les subscriptions configurés côté publisher.
// WP702 §1 les exclut explicitement de J7; WP703 §2.1 ne définit que l'API de souscription dynamique.
// exigence-na: RFC8639-2.5-MUST-1 WP702 §1 exclut la gestion des souscriptions configurées de J7.
// exigence-na: RFC8639-2.5-MUST-2 WP702 §1 exclut l'interface réseau par défaut du publisher configuré.
// exigence-na: RFC8639-2.5.1-MUST-1 WP702 §1 exclut les transitions d'état des receivers configurés.
// exigence-na: RFC8639-2.5.1-MUST-2 WP702 §1 exclut la suspension des receivers de souscriptions configurées.
// exigence-na: RFC8639-2.5.1-MUST-3 WP702 §1 exclut la reprise des receivers de souscriptions configurées.
// exigence-na: RFC8639-2.5.2-MUST-1 WP702 §1 exclut la configuration des souscriptions publisher.
// exigence-na: RFC8639-2.5.2-MUST-2 WP702 §1 exclut les augmentations de transport des receivers configurés.
// exigence-na: RFC8639-2.5.6-MUST-1 WP702 §1 exclut le rejeu des souscriptions configurées.
// exigence-na: RFC8639-2.5.7-MUST-1 WP702 §1 exclut le support publisher de la fonctionnalité configured.
