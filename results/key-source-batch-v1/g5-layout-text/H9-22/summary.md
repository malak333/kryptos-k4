# H9-22 CIA inscriptions (John 8:32 lobby text, Memorial Wall) as cyclic keys: ELIMINATED

- I1 (49 letters), I2 (62) and I3 (94), each forward and reversed. Offsets 0..len-1, 205 x 2 = 410 cyclic streams.
- Wording: not checked against cia.gov, because this run had no web access. The registered strings were used as they stand and are frozen by SHA-256 in result.json. No repo addendum exists.
- Control: a planted random 49-letter cyclic key at wrapping offset 40 gives 24/24 at offset 40, and only there, on 4 tableaux. The repeated-text scan agrees with the cyclic scan. One changed anchor gives 23.
- CLI agreement: `running-key` on files of len+73 letters (exactly len offsets) agrees with my scanner row by row on all 6 streams.
- Primary (18 configs per offset, 7,380 in total): best 6/24 (2 configurations), no 24/24. Family-wise expected count: 1.77.
- Secondary (8,103 registered-tableau configs, 3,322,230 in total): best 8/24 (8 configurations), no 24/24. Family-wise expected count: 6.72, which is at chance. The histogram matches the binomial expectation.
- Exact closure for I1: anchor pairs (21,70), (22,71), (23,72) and (24,73) are 49 apart. No registered tableau gives equal implied keys across all four pairs, so I1 can never reach 24/24.
