# H9-15 Carved layout (K4 at column 27 of a 31-wide panel) routes + periodic tableau, p<=12: ELIMINATED

- The carved lines reproduce K4 from cell 27 on. The 7 base orders run over K4-occupied cells only, each taken as pi, pi^-1, reverse(pi) and reverse(pi^-1). Removing duplicates, the identity and the plain global reversal leaves 20 distinct routes. 20 x 2 orders x 6 tableaux x 12 periods = 2,880 configs (registered limit: <=4,032).
- Control (plant): route (b)-inverse + Kryptos Vigenere p7 survives in both orders.
- Control (shuffles): 1,000 K4 letter shuffles give 0 survivors in total, against an expected 2.2e-12. The shuffles' minimum failures fall at 7-10; 73.2% have <=9.
- K4: 0 survivors. Expected chance survivors: 2.2e-15.
- Best partial: 9 failures out of 13 checks (route g-inverse, substitute-then-transpose, standard Vigenere or variant, p11). Family-wise expected count: 2.24, which is at chance. Shuffle p = 0.73.
- Per-config checks and failures are in per_config.json.
