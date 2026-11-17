#!/usr/bin/env bash
# End-of-milestone mutation sample (MVP, human decision of 2026-11-12, see DECISIONS.md).
#
# Usage: outils/verif-rouge/echantillon_mutants.sh <crate> <base-revision> <threshold> [seed] [size]
#   <crate>              mutated crate (critical code: nos-txn, security, replication)
#   <base-revision>      start of the milestone: only the code changed since this revision is mutated (--in-diff);
#                        if nothing changed in crates/<crate>/src, the whole crate is sampled
#   <threshold>          threshold from the crate's CLAUDE.md (80 for nos-txn and security, 70 otherwise)
#   [seed]               seed of the draw (default: the time); it is printed so the draw can be replayed
#   [size]               target number of mutants (50 by default)
# Optional variable FICHIERS: `-f` globs to pass to cargo-mutants (for example the security files).
#
# Draw: cargo-mutants cuts the list of mutants into n interleaved slices (--sharding round-robin);
# n = total / size; slice k = seed mod n is run. Only the tests of the mutated crate run.
# Exit code: that of score_mutants.py (0 if the estimated score reaches the threshold, 1 otherwise, 2 if nothing ran).
set -u
if [ $# -lt 3 ]; then
  sed -n '2,15p' "$0" >&2
  exit 4
fi
crate=$1
base=$2
threshold=$3
seed=${4:-$(date +%s)}
size=${5:-50}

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
  echo "sample $crate: no mutant (base $base)"
  exit 2
fi
n=$(( (total + size - 1) / size ))
[ "$n" -lt 1 ] && n=1
k=$(( seed % n ))
echo "sample $crate: base $base, seed $seed, $total mutants, slice $k/$n (about $(( total / n )) mutants)"

out="target/echantillon-mutants/$crate"
rm -rf "$out"
mkdir -p "$out"
cargo mutants "${args[@]}" --shard "$k/$n" --sharding round-robin -o "$out" -- --no-tests=pass
python3 outils/verif-rouge/score_mutants.py "$out" "$threshold"
