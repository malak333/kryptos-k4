# H9-15 verification: confirmed
- I parsed the carved lines from the JSON and built the grid and the 7 base orders from scratch. After deduplication there are 20 routes, and the set is identical to the scorer's. Of the base orders, c, d and g fall out as reversals of b, a and f.
- Plants made with my own encryption, in both orders: b-inverse with Kryptos Vigenere p7, plus e-rev, f-rev and d-inv-rev with other signs and periods. All give 0 failures in my scorer and in the scorer's score().
- K4: 2,880 configs, 0 survivors. Best partial 9 failures of 13. Expected false survivors 2.2e-15.
