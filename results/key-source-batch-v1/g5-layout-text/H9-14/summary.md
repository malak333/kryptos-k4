# H9-14 Sculpture-phrase keyed alphabets in Quagmire I/II/IV, decidable cells: ELIMINATED

- 8 phrase alphabets (all distinct) and a 12-alphabet pool. Cells scored: QI p13 and p16, QII p16, QIV p8, p13 and p16, each with 3 signs. 1,152 configs, the registered count exactly.
- Validations:
  - My periodic-tableau code reproduces the CLI's F15 periodic-tableau family exactly: 106,782 configs, 106,594 eliminated, the same 188 survivors, and expected 158.196.
  - pt=PALIMPSEST ct=KRYPTOS has 0 survivors at p1..26 in both the CLI and my code. At p8, p13 and p16 it fails 15/16, 11/11 and 8/8 checks (Vigenere).
  - The CLI `eliminate --wordlist phrases.txt` dictionary-quagmire family has 1,872 configs and 4 survivors, all at p=26 with c=1 and outside the registered cells. My code gives the same.
- Control: planted QIV pt=SHADOWFORCES ct=KRYPTOS p8 survives with c=16 under all 3 signs. One changed anchor makes it fail 1 check.
- K4: 0 survivors in the registered cells. Expected chance survivors: 1.95e-9.
- Best partial: 3/8 checks at p16 (6 configurations). Family-wise expected count: 1.12, which is at chance. The best free-key fit reproduces 19/24.
- Optional all-period run (p1..26, QI, QII and the QIV pool, with pairs containing standard deduplicated): 9,360 configs, 11 survivors, all at p=26 with c=1. These are chance-level and carry no weight. Poisson expectation 13.87, p(>=11) = 0.82.
- Note: the registered QIV pool includes the standard alphabet as a partner, so 48 of its pairs are really QI or QII cells. They were scored as registered.
