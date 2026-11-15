//! Justifications de non-applicabilité NSO pour le périmètre J7 de `nos-devices`.

// Le contrat WP702 §10 limite ADMINSTATE-09 à l'écoute de notifications quand la configuration est verrouillée;
// le contrôle des écritures de transaction, lectures et RPC n'est pas un comportement livré par ce contrat.
// exigence-na: NSO-DEVICE-ADMINSTATE-09 WP702 §10 ne spécifie que l'écoute des notifications en état config-locked.

// Le contrat WP702 §2.6 réutilise les identifiants chiffrés déjà présents dans l'inventaire;
// il ne spécifie ni ne modifie le stockage des noms distants ou des méthodes d'authentification.
// exigence-na: NSO-DEVICE-AUTHGROUP-06 WP702 §2.6 réutilise les identifiants J1 sans spécifier leur stockage.

// Le contrat WP702 §10 limite DATASTORE-04 à la détection sur running et indique que candidate
// est traitée par l'orchestrateur; la copie running vers candidate avant tentative n'est pas spécifiée ici.
// exigence-na: NSO-DEVICE-DATASTORE-04 WP702 §10 ne spécifie que la détection running, candidate relevant de l'orchestrateur.
