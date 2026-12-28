#!/bin/sh
B=/private/tmp/claude-501/s/975650578455/scratchpad/vtarget/release/vgromark
cd /Users/michaelnobile/Antigravity/Ciphers/results/structural-batch-v2/H10-01-verify
while pgrep -f run_large.sh > /dev/null; do sleep 10; done
: > null_G4vig_large_rank23.tsv
for s in 16 17 18 25 26 27 39 44 47 49 62 66 70 72 75 81 86 87 91 96 101 109 111 115 117 123 126 135 147 155 160 163 171 172 177 184 191 195 199 ; do
  THREADS=10 $B null $s $s 8 6 200 | grep -E "m=10 L=7|m=10 L=8|m=26 L=5|m=26 L=6" >> null_G4vig_large_rank23.tsv
done
