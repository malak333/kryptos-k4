#!/bin/sh
cd /Users/michaelnobile/Antigravity/Ciphers/results/structural-batch-v2/H10-01-verify
while pgrep -f run_g4large.sh > /dev/null; do sleep 10; done
: > null_G4vig_close_seeds.tsv
for s in 179 181; do
  THREADS=10 /private/tmp/claude-501/s/975650578455/scratchpad/vtarget/release/vgromark null $s $s 8 6 200 | grep -E "m=10 L=7|m=10 L=8|m=26 L=5|m=26 L=6" >> null_G4vig_close_seeds.tsv
done
