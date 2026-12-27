# H9-20 adversarial verification (German key-language test)

Not a claimed solution. Verdict: **confirmed** -- the scorer's elimination stands.

## Independent checks
- Corpus: pg5323.txt and german-v1.txt SHA-256 match the addendum. My own normalization
  (after the `*** START` line, before `*** END`, precomposed Ä/Ö/Ü/ä/ö/ü -> AE/OE/UE, ß -> SS,
  A-Z only; raw has no combining diaeresis) gives a byte-identical 477,573-letter stream.
- Fresh offline build of HEAD 008b465 in scratch gives JSON identical to the scorer's cli-registered.json.
- `scripts/verify.py`: own tableau/encryption code (37 alphabets parsed from src/eliminate.rs KEYWORDS,
  3 signs, key=pt / key=ct), key recovered by brute-force inversion of the forward encryption,
  own numpy trigram model. All 8,103 labels, key fragments and scores equal the CLI (max diff 0.0).
  Threshold -9.00693, held-out pass 99.90%, own uniform r_u = 10/4,000,000 = 2.5e-6, expected 0.020.
  K4: 0 compatible; best quagmire-iv beaufort pt=giza ct=tutankhamun key=pt (RRLODEHMLSEMN ECHEINKKGVO),
  -9.1859, held-out quantile 5.7e-4.
- Control with my encryption: 300 held-out German windows planted at random offsets on random registered
  configs; 300/300 keys recovered, 299/300 compatible (the miss is a genuinely low window, -9.82; 0.1% expected).
- Control on the actual CLI code: scratch copy patched only to read the ciphertext from PLANT_CT;
  60 of my planted ciphertexts: 60/60 fragments exact, 60/60 compatible, all rank 1, scores equal mine.

## Supplementary coverage (not registered)
Adding key read in the standard alphabet and all 26 rotations of the key index (covers A=1 index base and
indicator-alignment variants): 311,766 configs, 1 compatible (quagmire-iv beaufort pt=berlinclock ct=scheidt
key=pt shift=16, BGEIHMARSEFKA NMAJBEDSCHD, -8.953) vs 0.78 expected by chance -- consistent with chance, no lead.
