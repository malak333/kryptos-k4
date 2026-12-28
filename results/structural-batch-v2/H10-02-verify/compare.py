import json,sys
raw=json.load(open(sys.argv[1]))
lines=open(sys.argv[2]).read().splitlines()
mycells=[l for l in lines if l.startswith("CELLS")][0].split("\t")[1].split(",")
rows=sorted([l.split("\t") for l in lines if l.startswith("SEED")],key=lambda r:int(r[1]))
def key(name):
    m,r,a,model=name.split("-")
    return f"{model} {m} {r} {a}"
mism=0; ncomp=0
for c in raw["cells"]:
    nm=key(c["cell"]); i=mycells.index(nm)
    mine=[int(r[3].split(",")[i]) for r in rows]
    ncomp+=len(mine)
    if mine!=c["null_counts"]:
        mism+=1; print("NULL MISMATCH",nm)
print("cells",len(raw["cells"]),"per-seed comparisons",ncomp,"cells with mismatch",mism)
print("analyst control all accepted:",raw["planted_control"]["all_planted_accepted"], "brute mismatches", raw["brute_force_crosscheck"]["mismatches"])
print("k4 digit", raw["k4"]["tableaux_with_all_24_keys_le_9"], raw["k4"]["max_anchors_with_key_le_9_on_one_tableau"])
for c in raw["cells"]:
    if c["k4_fits"] or c["null_max"]: print(c["cell"],c["k4_fits"],c["verdict"],round(c["null_mean"],3),round(c["null_sd"],3),c["null_max"],c["null_ge_k4"],round(c["p_value_plus_one"],4))
print(sum(1 for c in raw["cells"] if c["verdict"]=="impossible"),"impossible cells")
