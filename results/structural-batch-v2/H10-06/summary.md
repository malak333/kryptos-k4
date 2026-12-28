# H10-06: structure of the anchor-implied key on the 4,107 registered tableaux

Exploratory, as the prereg says. Nothing here is a finding, and nothing here is a lead.

**Result.** No relation type rises above the ciphertext-shuffle null. That holds for the raw p-values and for the family-wise adjustments. The smallest raw upper-tail p among all 11 statistics is 0.077 (`AP_nonconst_total`, extended null). Under the null, 43% of shuffles produce a minimum p at least that small. Zero of the 11 statistics fall below p < 0.05, while a shuffle averages 0.50. No type comes near the prereg's p < 0.002 lead threshold.

Inputs were the public anchors only (zero-based 21–33 `EASTNORTHEAST` and 63–73 `BERLINCLOCK`) and the K4 ciphertext. I used no other plaintext. The prereg file's hash checks out unchanged (`d563c1f8…2a5b`).

## What was computed

For each tableau of `all_tableaux(registered_alphabets())` (37 × 37 × 3, same order as the crate), I took the implied key index at the 24 anchors. The signs follow `src/eliminate.rs`: Vigenère k = C(c) − P(p), Beaufort k = C(c) + P(p), variant Beaufort k = P(p) − C(c), all mod 26. I then listed every exact relation of the three types the prereg names. The full listing is in `tableaux_relations.jsonl`, one line per tableau. Each line has the key, every equal pair, every cross-run constant-difference group, every 4-term AP, and a per-tableau p-value.

How I read each ambiguous step (all disclosed; every reading is in the family-wise correction):

- **Equal keys at two positions (EQ).** All 276 anchor pairs. The primary statistic is the count summed over the 4,107 tableaux. The secondary statistics are the maximum over tableaux, and the cross-run (143 pairs) and within-run (133 pairs) parts.
- **Constant differences across the runs at a fixed offset (XD).** I take an offset d = 30..52, with i in run A and i+d in run B. A relation instance is two such pairs at the same d with the same difference k[i+d] − k[i]. There are 495 candidate pair-pairs per tableau. The primary statistic is the summed count. The secondary statistics are:
  - the maximum over tableaux;
  - the number of (d, δ) cells holding on at least 4 pairs (`XD_m4`);
  - the number of maximal contiguous blocks of at least 4 consecutive positions with constant difference (`XD_contig4`). This is the reading "a segment of the BERLINCLOCK key is a shifted copy of the EASTNORTHEAST key".

  δ = 0 is included.
- **Arithmetic progressions of length ≥ 4 (AP).** These are positions a, a+s, a+2s, a+3s, all anchors, whose keys step by a constant mod 26. Exactly 37 such position windows exist, and all of them lie inside a single run, because no 4-term progression can span the gap. I count 4-term windows, so a 5-term AP counts twice. A key step of 0 is allowed in the primary statistic, and a step of 13 counts as an AP mod 26. The secondary statistic `AP_nonconst` excludes step 0. All relations are on the tableau's key *index*. Equality does not depend on how the key letter is read, but differences and APs are index relations.

**Nulls.** The primary null follows the prereg: `random.Random(seed).shuffle` of the 97 K4 letters, seeds 1..200, with the anchors read at the same positions and the same computation. I also ran an extended null with seeds 201..20,200 (20,000 shuffles), only to resolve small p-values. It does not widen the hypothesis. The p-value is upper-tail, (1 + #{null ≥ obs}) / (N + 1). Lower-tail p-values are in `result.json` for information.

## K4 against the null

| statistic | tier | K4 | null (200) mean ± sd | p (200) | p (20k) | z | Westfall–Young, all 11 | WY, 3 primary |
|---|---|---|---|---|---|---|---|---|
| EQ_total | primary | 45416 | 43500.2 ± 2902.4 | 0.239 | 0.258 | +0.61 | 0.852 | 0.586 |
| XD_total | primary | 78007 | 78185.1 ± 730.4 | 0.607 | 0.585 | −0.24 | 0.997 | 0.928 |
| AP_total | primary | 260 | 226.9 ± 31.3 | 0.134 | 0.121 | +1.16 | 0.593 | 0.317 |
| EQ_max | secondary | 31 | 27.4 ± 4.0 | 0.164 | 0.160 | +1.06 | 0.695 | – |
| XD_max | secondary | 37 | 39.3 ± 3.0 | 0.831 | 0.867 | −0.82 | 1.000 | – |
| AP_max | secondary | 3 | 2.3 ± 0.5 | 0.299 | 0.315 | +1.17 | 0.929 | – |
| EQ_cross_total | secondary | 24997 | 22670.3 ± 1994.7 | 0.149 | 0.149 | +1.26 | 0.655 | – |
| EQ_within_total | secondary | 20419 | 20830.0 ± 2088.2 | 0.403 | 0.425 | −0.23 | 0.974 | – |
| XD_m4_total | secondary | 342 | 373.0 ± 32.2 | 0.836 | 0.815 | −0.86 | 1.000 | – |
| XD_contig4_total | secondary | 15 | 18.6 ± 6.3 | 0.687 | 0.722 | −0.54 | 1.000 | – |
| AP_nonconst_total | secondary | 259 | 218.6 ± 31.5 | 0.119 | 0.077 | +1.45 | 0.431 | – |

**Family-wise picture.**
- Westfall–Young single-step min-p over all 11 statistics, on the 20k null: the smallest adjusted p is 0.43.
- Bonferroni over 11 at the prereg's 0.002 needs a raw p below 1.8e−4. The smallest raw p is 0.077.
- K4 has 0 of 11 statistics at p < 0.05. Every shuffle has at least 0, and the null mean is 0.50.
- Low tail: nothing is unusually *low* either. The smallest lower-tail p is 0.19 (`XD_m4_total`).

**Per tableau, also at chance.** The most extreme single tableaux each have a per-tableau p of about 1e−4 to 1e−3. Examples:
- EQ = 31 on Quagmire IV Beaufort pt=worldclock ct=scheidt, whose key is `SUMPITTNBTTTU XHTYTWTCKWS`;
- AP = 3 on Quagmire IV Vigenère pt=scheidt ct=giza.

With 4,107 tableaux, and 2,738 distinct structures, extremes like these are expected. The max-over-tableaux statistics already account for them: EQ_max p = 0.16, AP_max p = 0.31, XD_max p = 0.87. The number of tableaux with per-tableau p < 0.002 is EQ 9, XD 5, AP 2, `XD_m4` 3 and `XD_contig4` 0, against about 8.2 expected per type.

**Facts that hold on every tableau.** Only one pair is forced equal: zero-based 27/65 (Bean's equality, R→P at both). That pair contributes 4,107 to `EQ_total` and is the main reason K4's `EQ_cross_total` sits at z = +1.3. 22 pairs are forced unequal, because they share a plaintext letter or a ciphertext letter but not both. The remaining 253 pairs depend on the tableau.

## Planted control (`control.py`, `control_result.json`)

Each synthetic text is 97 letters: random plaintext, with the anchor plaintext placed at the anchor positions, encrypted on a random registered tableau. For each text I computed the 11 p-values against 600 shuffles of the text itself (seeds 1..600).

| planted key | texts | planted relations found on true tableau | signature on wrong tableaux | stats with high power (p < 0.002) |
|---|---|---|---|---|
| linear k = a + b·i | 15 | 15/15 | 0/4,500 | XD_max 100%, AP_max 100%, XD_contig4 73%, AP_total 47% |
| periodic, period 3–12 | 15 | 15/15 | 0/4,500 | XD_max 87%, EQ_total 33%, EQ_max 33% |
| shifted copy, k[j] = k[j−d0] + δ for run B, d0 ∈ {40,41,42} | 15 | 15/15 | 0/4,500 | XD_max 100% |
| random iid key (calibration) | 60 | – | – | false-positive rate per statistic at p < 0.05: 0–12%; any of 11 at p < 0.002: 2/60 |

The detector accepted every planted configuration and rejected the planted signature on all 13,500 wrong tableaux checked.

The Vigenère and variant-Beaufort mirror of the true tableau, on the same alphabets, has key −k. It carries the linear and periodic signatures exactly (10/10 each). For the shifted key it carries the signature only when δ = 13 (1/10), because the mirror's difference is −δ.

Power caveat: the summed `_total` statistics dilute a structure carried by one tableau among 4,107. Against a shifted-copy key, `XD_total` detects only 1/15, while `XD_max` detects 15/15. A null result on the totals therefore says that many tableaux are not jointly structured. The `_max` rows answer whether any single tableau is structured, and they are null too.

## Protocol notes and discrepancies

1. **The prereg's p < 0.002 threshold cannot be reached with its own 200-shuffle null.** With (b+1)/(N+1), the smallest attainable p is 1/201 ≈ 0.00498. The batch-wide rule ("evidence only if it exceeds the shuffle null at p < 0.002") can therefore only be met under a b/N convention with zero exceedances. This affects every count comparison in H10-01..05, not just this one. I added the 20k extended null for that reason, and the conclusion is the same under both nulls.
2. **The prereg contradicts itself on p-values.** H10-06's heading says "no p-value", but its body asks for p < 0.002 against the null. I followed the body and treat every p-value as exploratory.
3. **Order deviation.** A pipeline smoke test printed K4 statistics before the planted control was run. I then discarded that run, along with an aborted 100k-shuffle run stopped under machine load (load average about 300 from other jobs). The archived run order is control first, then K4. No definition, statistic or threshold changed after the smoke test. The extended-null size went from 100k to 20k because of compute time, which is disclosed here.
4. **Duplicate structure inside the 4,107 (an observation, not a bug).** Vigenère and variant Beaufort on the same alphabet pair give keys k and −k. Every relation type here is invariant under k → u·k + v, so those 1,369 pairs are exact duplicates. Up to affine maps there are 2,738 distinct structures, and I found no duplicated key vectors. The same pairing holds for periodic-key consistency. In `results/eliminations/anchor-elimination-v6/result.json`, periodic-tableau survivors appear as Vigenère/variant-Beaufort twins. The summed expected-survivor figure (158.2 against 188 observed) is still unbiased, but its spread is larger than independence would suggest. Nothing is wrongly eliminated by this.
5. **Independent checks.** `k4rel.py` rebuilds the alphabets, anchors and signs without the crate. It asserts equality with `repo_dump.json`, which the crate's own `registered_alphabets()`, `anchor_letters()`, `Sign::key` and `K4_CIPHERTEXT` produced. A separate loop-based relation lister matches the vectorized counter on all 4,107 tableaux, for K4 and for shuffle seed 1, on all 11 statistics.

## Files

- `k4rel.py`: core definitions, and the fast and slow relation counters.
- `h10_06.py`: K4 scoring and nulls.
- `control.py`: planted control.
- `result.json`: the combined result.
- `main_result.json`, `control_result.json`: raw outputs.
- `tableaux_relations.jsonl`: the per-tableau listing.
- `null_primary_stats.npy`, `null_extended_stats.npy`: null replicates by statistic.
- `repo_dump/`: Rust crate dump.
- `commands.txt`: the exact commands.
