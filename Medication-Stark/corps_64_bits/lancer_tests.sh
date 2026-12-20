#!/bin/sh
# Lance les 5 types de tests de ce dossier. Usage : sh lancer_tests.sh [1 2 3 4 5]
# THREADS=4 sh lancer_tests.sh  fixe le nombre de cœurs utilisés.
cd "$(dirname "$0")"
TYPES=${*:-"1 2 3 4 5"}
for t in $TYPES; do
  f=$(ls tests/type${t}_*.py)
  echo "== $f"
  python3 "$f" || exit 1
  tail -n 4 resultats/$(basename "$f" .py)/type$t.log
done
