"""H9-07 controls: (a) Rubin test vector in Python and Rust; (b) planted registered wheel pair recovered at 24/24;
(c) Rust plaintexts cross-checked against Python reference."""
import sys, random, subprocess, json
D = "results/key-source-batch-v1/g4-chao-trifid/H9-07"
sys.path.insert(0, D); import chao
BIN = D + "/chaoscan/target/release/chaoscan"
ANCH = "21:EASTNORTHEAST,63:BERLINCLOCK"
res = {}
L, R = "HXUCZVAMDSLKPEFJRIGTWOBNYQ", "PTLNBQDEOYSFAVZKGJRIHWXUMC"
PT, CTV = "WELLDONEISBETTERTHANWELLSAID", "OAHQHCNYNXTSZJRRHJBYHQKSOUJY"
res["vector_python_enc"] = chao.encrypt(L, R, PT) == CTV
res["vector_python_dec"] = chao.decrypt(L, R, CTV) == PT
open(D + "/rubin_alph.txt", "w").write(f"rubinL {L}\nrubinR {R}\n")
out = subprocess.run([BIN, D + "/rubin_alph.txt", CTV, "0:" + PT, "0"], capture_output=True, text=True).stdout
full = [l for l in out.splitlines() if l.startswith("FULL")]
res["vector_rust_full_lines"] = full
res["vector_rust_ok"] = any(l.split()[1:5] == ["rubinL", "0", "rubinR", "0"] for l in full)
# (b) plants
rng = random.Random(907)
base = chao.base_alphabets()
plants = []
for t in range(3):
    (nl, al), (nr, ar) = rng.choice(base), rng.choice(base)
    rl, rr = rng.randrange(26), rng.randrange(26)
    pt = [rng.choice(chao.STD) for _ in range(97)]
    for s, w in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
        pt[s:s + len(w)] = w
    pt = "".join(pt)
    ct = chao.encrypt(al[rl:] + al[:rl], ar[rr:] + ar[:rr], pt)
    out = subprocess.run([BIN, D + "/alphabets.txt", ct, ANCH, "5"], capture_output=True, text=True).stdout
    full = [l.split() for l in out.splitlines() if l.startswith("FULL")]
    found = any(f[1:5] == [nl, str(rl), nr, str(rr)] for f in full)
    plants.append({"left": nl, "rotL": rl, "right": nr, "rotR": rr, "ct": ct, "recovered_at_24": found,
                   "n_full_configs": len(full),
                   "full_configs_all_joint_rotations_of_plant": all(f[1] == nl and f[3] == nr and (int(f[2]) - int(f[4])) % 26 == (rl - rr) % 26 for f in full),
                   "rust_plaintext_matches": all(f[5] == pt[:len(f[5])] for f in full)})
res["plants"] = plants
# (c) cross-check Rust vs Python on K4 for random configs: run rust on one-alphabet files
CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
ok = True
for t in range(20):
    (nl, al), (nr, ar) = rng.choice(base), rng.choice(base)
    open(D + "/tmp_alph.txt", "w").write(f"{nl} {al}\n" + (f"{nr} {ar}\n" if nr != nl else ""))
    out = subprocess.run([BIN, D + "/tmp_alph.txt", CT, ANCH, "100000"], capture_output=True, text=True).stdout
    for l in out.splitlines():
        if l.startswith("BEST"):
            _, a1, r1, a2, r2, ptr = l.split()
            A1 = dict(base)[a1]; A2 = dict(base)[a2]; r1 = int(r1); r2 = int(r2)
            ok &= chao.decrypt(A1[r1:] + A1[:r1], A2[r2:] + A2[:r2], CT)[:len(ptr)] == ptr
res["rust_vs_python_k4_crosscheck"] = bool(ok)
json.dump(res, open(D + "/control_result.json", "w"), indent=1)
print(json.dumps(res, indent=1))
