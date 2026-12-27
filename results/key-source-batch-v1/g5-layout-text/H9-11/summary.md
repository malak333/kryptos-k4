# H9-11 Morse-plate letter stream as direct running key: ELIMINATED (registered variants)

- Stream built from the registered L1..L7 tokens; asserts reproduce the registered 107-letter E-kept stream (32 E's, 26 standalone) and the 81-letter stripped stream exactly.
- Configs: 12,337,920 (E-kept 2,540,160 + stripped 9,797,760), the registered count exactly. Primary subset (Wikipedia order, forward): 1,224.
- Controls: (1) The scanner reproduces the CLI `running-key` same-alphabet rows on wiki107.txt and on the doubled stripped stream (offsets 0..80), row by row. Best: 4/24 at offsets 7 and 9 (107), 5/24 at offsets 22 and 33 (81), the same in both tools. (2) Plant: order #1234 (0-based lexicographic permutation index), INTERPRETATIU, reversed, o=5, Beaufort, KRYPTOS. It gives 24/24, and changing one anchor gives 23.
- K4 primary: best 5/24, no 24/24. Family-wise expected count 1,224 x P(Bin(24,1/26)>=5) = 2.37.
- K4 secondary (all 5,040 orders): best 8/24 (14 configurations), no 24/24. Expected count 24.95, so this is at chance. The histogram matches the binomial expectation.
- How the registered wording was read: "reversed" means each line's letters are reversed and the line order is kept. Together with all 7! line orders, this also covers reversing the whole stream. "Final E absent" removes L5's final E token wherever L5 falls. The stripped stream has no trailing-E variant.
