#!/bin/bash
# Planted controls at fixed hard cells. $1 = solver label (fc|dfs)
R=/private/tmp/claude-501/s/975650578455/scratchpad/vsolver-target/release
for c in "13 1" "17 3" "18 6" "11 8" "13 3" "16 12" "16 2" "17 5" "16 0" "19 9"; do
  set -- $c
  if [ "$MODE" = fc ]; then out=$(FIXP=$1 FIXS=$2 FC=1 timeout 900 $R/uf control 50 1e7 $(( $1 * 100 + $2 )) 26);
  else out=$(FIXP=$1 FIXS=$2 timeout 900 $R/vsolver control 50 2e7 $(( $1 * 100 + $2 )) 26); fi
  echo "== p=$1 s=$2 [$MODE]: $(echo "$out" | grep -Ei "planted|undecided" | tr '\n' ';')"
done
