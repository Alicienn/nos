# Exigences avec identifiants (WP009)

Chaque exigence du projet a un identifiant stable. Les specs et les tests citent ces identifiants ; le
rapport de traçabilité (WP012) liste ce qui est couvert. Format contrôlé par
`python3 outils/exigences/valider.py connaissances/exigences` (code 0 si tout est valide, 1 s'il y a des
erreurs, une ligne par erreur `fichier:ligne: raison`, 2 pour une erreur d'usage).

| Dossier ou fichier | Contenu | Écrit par |
|---|---|---|
| `rfc/RFC<n>.md` | MUST et SHOULD des quinze RFC (générés, ne pas modifier à la main) | `outils/exigences/extraire.py` (WP009) |
| `brief.md` | décisions du brief, une phrase chacune | WP009 |
| `nso/*.md` | identifiants stables des contrats de compatibilité | tests synthétiques du projet |
| `gnmi.md` | spécification gNMI (`gNMI-spec-<section>-<MUST\|SHOULD>-<k>`) | WP129, à J5 |

## 1. Exigences des RFC

Identifiant : `RFC<n>-<section>-<MUST|SHOULD>-<k>`, par exemple `RFC6241-7.2-MUST-3`.
Ligne de table : `| id | section | niveau | texte | fiche |`. Le `texte` est la phrase de la RFC (reprise permise
par la licence IETF ; une phrase de plus de 500 caractères est ramenée à une fenêtre autour du mot-clé,
marquée par « … »). La colonne `fiche` est le chemin relatif de la fiche de section de `connaissances/rfc/`,
suivi de ` p. <n>` : la page RFC où figure le mot-clé (citation).

### Règle de numérotation (reproductible à la main)

1. La **section** est le numéro de la plus petite section numérotée qui contient la phrase (`8.3.4.1`, `A.1`),
   tel qu'écrit dans la fiche, sans point final. Une fiche contient le texte d'une seule section ; les
   sous-sections ont leur propre fiche et leur propre numérotation (`7.2` et `7.2.1` sont séparées).
2. Mots-clés comptés, **en majuscules seulement**, comme mots entiers (`must`, `should`, `when` des blocs de
   code YANG ou ABNF ne comptent pas) :
   - famille `MUST` : `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT` ;
   - famille `SHOULD` : `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`.
   `MAY` et `OPTIONAL` ne sont pas comptés. `MUST NOT` est **une** occurrence (de même `SHALL NOT`,
   `SHOULD NOT`, `NOT RECOMMENDED`), même si un retour à la ligne ou un saut de page sépare les deux mots.
3. `k` est le rang de l'occurrence dans la section **et** dans la famille, en ordre de lecture, à partir de 1.
   Deux mots-clés dans la même phrase donnent deux exigences (même texte).
4. Exclus : le paragraphe de terminologie qui cite les mots-clés de BCP 14 / RFC 2119 (« The key words "MUST",
   ... », y compris sa copie dans la description d'un module YANG), les en-têtes et pieds de page, et la fiche
   `0-preambule` (page de titre, résumé, table des matières). Le texte des modules YANG et des exemples est
   compté : il est normatif.
5. Les repères `<!-- page: N -->` des fiches tombent parfois au milieu d'une phrase : ils sont retirés avant le
   découpage en phrases ; la page conservée est celle du mot-clé. La numérotation `k` ne dépend pas du
   découpage en phrases, seulement de l'ordre des mots-clés.

`python3 outils/exigences/extraire.py` réécrit les quinze fichiers ; `--verifier` recalcule tout en mémoire
et sort avec le code 1 si un fichier commité diffère de la sortie de l'outil (fichier modifié, manquant ou en trop).

## 2. Exigences du brief

Identifiant : `BRIEF-<THEME>-<n>`. Ligne de table : `| id | theme | exigence | rubrique du brief |`. Toutes sont de
niveau MUST. **Cette table fait foi pour tous les WP** (CATALOGUE §1.8) ; ne jamais renuméroter.

| Thème | Numéros | Sujet |
|---|---|---|
| `SIG` | 1 à 5 | les cinq apports « signature » |
| `PERF` | 1 à 11 | les neuf lignes du tableau de performance (1 à 9), recul de 5 % (10), rythme des mesures (11) |
| `PRUD` | 1 à 3 | déploiements prudents |
| `SEC` | 1 à 5 | sécurité et secrets |
| `JUR` | 1 à 7 | politique de distribution |
| `TEST` | 1 à 9 | les sept types de tests (1 à 7), tests verrouillés (8), couverture (9) |
| `TRACE` | 1 à 3 | traçabilité |
| `BANC` | 1 à 3 | banc de test |
| `CONN` | 1 à 4 | base de connaissances |
| `TECH` | 1 à 16 | choix techniques (1 à 10 : lignes du tableau dans l'ordre ; 11 : banc ; 12 à 16 : lignes ajoutées) |
| `PROD` | 1 à 10 | décisions de produit et de compatibilité |

## 3. Contrats de compatibilité

Identifiant : `NSO-<DOMAINE>-<SUJET>-<NN>` (`NN` sur deux chiffres), par exemple `NSO-SERVICE-DELETE-04`. Domaines :
`DEVICE`, `TXN`, `SERVICE`, `TEMPLATE`, `NB`, `CLI`, `PKG`, `PYAPI`, `OPS`, `HA`.
Le préfixe historique `NSO-` est conservé afin de ne pas casser la traçabilité des tests. Il désigne un contrat
de compatibilité du projet, pas une copie ni une citation d'un contenu tiers.

Ligne de table : `| id | contrat | autorite | statut | jalon | notes |`.

- `contrat` : indique que le comportement observable est défini par les tests synthétiques citant l'identifiant ;
- `autorite` : toujours `tests du projet` ;
- `statut` : toujours `défini par le projet` ;
- `jalon` : `J1` à `J8`, ou `après v1.0` ;
- `notes` : toujours `—` dans le dépôt public.

Le registre est défini par les tests synthétiques et les implémentations du projet qui citent ses identifiants.

## 4. Références de groupe

Utilisées dans les specs et les tableaux ; développées par `outils/exigences/ids.py` (`developper`).

| Référence | Sens |
|---|---|
| `RFC6241-7.2` | toutes les exigences de la section 7.2 **et de ses sous-sections** |
| `RFC6241-7.1..7.9` | les sections sœurs 7.1 à 7.9 et leurs sous-sections |
| `RFC8040` | toute la RFC |
| `NSO-DEVICE` | tout le domaine ; `NSO-TXN-ROLLBACK` : tout le sujet (forme citée tant que les numéros n'existent pas) |
| `gNMI-spec-<section>` | section de la spécification gNMI (exigences extraites par WP129) |
| `gNMI-spec` | référence externe reconnue, non développée avant WP129 |

Une référence RFC ou brief qui ne correspond à aucune exigence connue (RFC absente, section vide, intervalle
incohérent) est une erreur explicite. Un groupe NSO sans exigence livrée donne une liste vide.

## 5. Citer une exigence dans les tests et les specs

- Rust : `// exigence: <ID>` ; Python et scénarios YAML : `# exigence: <ID>`.
- Les scénarios et les specs portent aussi un champ `exigences: [<ID>, ...]` (références de groupe permises).
- Exigence qui ne s'applique pas à un module, ou reportée à un WP nommé : `exigence-na: <ID> <raison>`. Le rapport
  de traçabilité la compte comme justifiée, pas comme couverte.
