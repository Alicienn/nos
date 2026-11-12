#!/usr/bin/env bash
# Échantillon de mutation de fin de jalon (MVP, décision humaine du 2026-11-12, voir DECISIONS.md).
#
# Usage : outils/verif-rouge/echantillon_mutants.sh <crate> <révision-de-base> <seuil> [graine] [taille]
#   <crate>              crate mutée (code critique : nos-txn, sécurité, réplication)
#   <révision-de-base>   début du jalon : seul le code changé depuis cette révision est muté (--in-diff) ;
#                        si rien n'a changé dans crates/<crate>/src, toute la crate est échantillonnée
#   <seuil>              seuil du CLAUDE.md de la crate (80 pour nos-txn et la sécurité, 70 sinon)
#   [graine]             graine du tirage (par défaut l'heure) ; elle est affichée pour pouvoir rejouer
#   [taille]             nombre de mutants visé (50 par défaut)
# Variable facultative FICHIERS : globs `-f` à passer à cargo-mutants (par exemple les fichiers de sécurité).
#
# Tirage : cargo-mutants coupe la liste des mutants en n tranches entrelacées (--sharding round-robin) ;
# n = total / taille ; la tranche k = graine mod n est lancée. Seuls les tests de la crate mutée tournent.
# Code de sortie : celui de score_mutants.py (0 si le score estimé atteint le seuil, 1 sinon, 2 si rien n'a tourné).
set -u
if [ $# -lt 3 ]; then
  sed -n '2,15p' "$0" >&2
  exit 4
fi
crate=$1
base=$2
seuil=$3
graine=${4:-$(date +%s)}
taille=${5:-50}

diff=$(mktemp)
trap 'rm -f "$diff"' EXIT
git diff "$base" -- "crates/$crate/src" > "$diff" || exit 4

args=(-p "$crate" --test-tool nextest --timeout 120)
if [ -s "$diff" ]; then
  args+=(--in-diff "$diff")
fi
for f in ${FICHIERS:-}; do
  args+=(-f "$f")
done

total=$(cargo mutants "${args[@]}" --list 2>/dev/null | grep -c .)
if [ "$total" -eq 0 ]; then
  echo "échantillon $crate : aucun mutant (base $base)"
  exit 2
fi
n=$(( (total + taille - 1) / taille ))
[ "$n" -lt 1 ] && n=1
k=$(( graine % n ))
echo "échantillon $crate : base $base, graine $graine, $total mutants, tranche $k/$n (environ $(( total / n )) mutants)"

sortie="target/echantillon-mutants/$crate"
rm -rf "$sortie"
mkdir -p "$sortie"
cargo mutants "${args[@]}" --shard "$k/$n" --sharding round-robin -o "$sortie" -- --no-tests=pass
python3 outils/verif-rouge/score_mutants.py "$sortie" "$seuil"
