# Claude Instructions

@AGENTS.md

The line above is a Claude Code `@`-import. Other agents should read `AGENTS.md` manually — it holds the canonical rules.

Do not run `/init` here. It will overwrite this pointer.

## Pour l'orchestrateur : ménage du disque

Le disque C: est presque plein. Après chaque paquet accepté ou fusionné, supprimer tout de suite son dossier de build
`~/nos-target/<worktree>` (et `~/nos-target/gem-<wp>`), sa copie isolée `~/gem/<wp>` et son worktree. Ne jamais
supprimer le build de master (`~/nos-target/<nom du dossier du dépôt>`, utilisé par les fusions). Vérifier `du -sh ~/nos-target` à
chaque point d'étape.

## Pour l'orchestrateur : distribution publique

La politique de distribution publique d'`AGENTS.md` s'applique aux consignes, aux fichiers et aux messages de commit.
Après une fusion, exécuter les contrôles du dépôt et respecter les crochets Git configurés localement.
