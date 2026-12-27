# H9-05 verification: confirmed
- verify_h905.py runs a forward brute force (predicted ciphertext letter vs CT) over 12 units x 26^3 x 4 numberings,
  843,648 configs. The histogram is identical to the scorer's. Best 8/24 (the same 4 configs), no 24/24.
- 6 plants made with the verifier's encryption, including a decipher-form plant and a 1-based-i plant, all recovered by
  the scorer's scan. Each has exactly 2 survivors (the (b+13, d+13) twin), and every survivor decrypts the whole plant.
  This confirms that the decipher and 1-based forms are reparametrisations, as registered.
- Family-wise expected count at 8: 1.71 (0.85 counting distinct keystreams). Bean check: 38b + 3496d = 12(b+d) mod 26.
