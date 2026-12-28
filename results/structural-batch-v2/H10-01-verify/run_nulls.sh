#!/bin/sh
B=/private/tmp/claude-501/s/975650578455/scratchpad/vtarget/release/vgromark
cd /Users/michaelnobile/Antigravity/Ciphers/results/structural-batch-v2/H10-01-verify
THREADS=8 $B null 1 200 6 4 1ff > null_G123_small_s1-200.tsv
THREADS=8 $B null 1 200 6 4 200 > null_G4vig_small_s1-200.tsv
