#!/bin/sh
B=/private/tmp/claude-501/s/975650578455/scratchpad/vtarget/release/vgromark
cd /Users/michaelnobile/Antigravity/Ciphers/results/structural-batch-v2/H10-01-verify
while pgrep -f run_nulls.sh > /dev/null; do sleep 10; done
: > null_G123_large_spot.tsv
for s in 2 51 72 81 115 160 190 1 3; do
  THREADS=10 $B null $s $s 8 6 1ff | awk -F'\t' 'NR==1 && FNR==1 {next} {print}' | grep -E "m=10 L=7|m=10 L=8|m=26 L=5|m=26 L=6" >> null_G123_large_spot.tsv
done
