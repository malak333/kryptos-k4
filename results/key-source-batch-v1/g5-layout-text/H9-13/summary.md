# H9-13 Keyed columnar (widths 9-16, single and double) + periodic tableau, p<=13: ELIMINATED

- 23 keys (19 words, plus D11 and D10 each with left-to-right and right-to-left ties) x 4 variants (tau, tau^-1, tau.tau, (tau.tau)^-1) x 2 orders x 6 tableaux x 13 periods = 14,352 configs. Semantics follow columnar_order, routed_pairs and periodic_outcome.
- Rank-builder check: ZEBRAS on WEAREDISCOVEREDFLEEATONCE gives EVLNACDTESEAROFODEECWIREE, the textbook irregular columnar result. BALLOON gives ranks 2,1,3,4,6,7,5.
- Controls: double columnar BERLINCLOCK + Kryptos Beaufort p9 survives in both orders. D11 (ties right to left) tau^-1 + Vigenere key ABSCISSA (standard tableau, p8) survives in both orders.
- K4: 0 survivors. Expected chance survivors: 2.0e-13.
- Best partial: 8 failures out of 11 checks at p=13 (3 configurations, for example PALIMPSEST tau, substitute-then-transpose, standard Vigenere). Family-wise expected count of configurations at least this good: 6.17, which is at chance. The best free-key fit reproduces 16/24.
- H-S5 sub-result: no configuration survives at p=7, 8 or 10, so the keyword keys KRYPTOS, ABSCISSA and PALIMPSEST are eliminated too.
