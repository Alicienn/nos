# Rapport de la démo

Cette démo reprend l'image tout-en-un et les scripts de démarrage précédemment
préparés sur une branche de travail locale. Elle lance le serveur et trois
routeurs `nos-sim`, charge le profile et le module YANG de démonstration, puis
synchronise les routeurs avant d'ouvrir RESTCONF et la CLI.

WP835 adapte le démarrage au format de configuration actuel, sert le module
avec `nos-sim --module`, utilise les commandes de synchronisation disponibles
dans la CLI active et ajoute un banc Docker de contrôle. Les étapes Docker
restent à exécuter dans un environnement avec un moteur Docker opérationnel.
