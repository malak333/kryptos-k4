#!/bin/sh
# H10-04: build and run every stage. Outputs land next to this script.
set -e
cd "$(dirname "$0")"
OUT=$(pwd)
TARGET=${CARGO_TARGET_DIR:-$OUT/h1004/target}
( cd h1004 && CARGO_TARGET_DIR="$TARGET" cargo build --release --offline )
B="$TARGET/release/h1004"
"$B" control       "$OUT/control.json"                 | tee "$OUT/control.log"
"$B" autokey       "$OUT/autokey.json" 200 2000000000  | tee "$OUT/autokey.log"
"$B" selfkey       "$OUT/selfkey.json" 200             | tee "$OUT/selfkey.log"
"$B" dump-shuffles "$OUT/shuffled_ciphertexts.json" 200
"$B" crosscheck    "$OUT/crosscheck.json" 20 20000000  | tee "$OUT/crosscheck.log"
python3 independent_check.py autokey.json shuffled_ciphertexts.json > independent_check.json
python3 make_result.py
