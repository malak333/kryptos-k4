# H9-04 verification: confirmed
- Independent Rust brute force (h904/src/main.rs): every (tableau, m 2..48, s 0..m-1, b 1..25, a 0..25) enciphered
  FORWARD at the 24 anchors, with no residue shortcut. Alphabets and tableaux were rebuilt from src/eliminate.rs, and the
  encryption table was self-checked against the literal Sign::key. Result: 3,136,721,250 configs. The histogram is
  identical to the scorer's, bin for bin. Best 11/24 (33 configs), no 24/24 (k4_bruteforce.json).
- Plants made with the verifier's own encryption (plant_control.py), including m=2 s=1 b=25 a=0, m=48 s=47, Beaufort
  and mixed alphabets: all recovered at 24/24 by the scorer's scan and by the verifier's. Full-score sets and histograms
  were identical.
- Shuffle null (own seed, 100 shuffles, 12 std/KRYPTOS tableaux): 0 survivors, best per shuffle 6-9.
- Family-wise expected count at 11: 1.34. Full-match chance: 3.4e-25.
