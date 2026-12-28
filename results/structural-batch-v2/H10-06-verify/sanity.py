import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, json
from vcore import *
labels, table = build_tableaux()
print("alphabets", len(ALPHS), "tableaux", len(labels))
print("XD offsets", min(XD), max(XD), "pairs", sum(len(a) for a,_ in XD.values()), "pair-of-pairs", sum(len(a)*(len(a)-1)//2 for a,_ in XD.values()))
print("AP windows", len(APW))
# roundtrip encryption vs table
rng=np.random.default_rng(5)
for t in rng.integers(0,len(labels),200):
    pn,cn,s=labels[t]; po=dict(ALPHS)[pn]; co=dict(ALPHS)[cn]
    p=int(rng.integers(26)); k=int(rng.integers(26)); c=encrypt_letter(po,co,s,p,k)
    assert table[t,p,c]==k
print("roundtrip ok")
K=keys_for(table,CT)
st=stats(K); sm=summary(st); print(json.dumps(sm))
for n in ["EQ","AP","XD"]:
    t=int(st[n].argmax()); print(n,"max at",labels[t], st[n][t], "".join(chr(65+x) for x in K[t]))
# forced pairs
c=np.array([ord(ch)-65 for ch in CT])[POS]
fe=[(int(POS[a]),int(POS[b])) for a,b in PAIRS if PT[a]==PT[b] and c[a]==c[b]]
fu=[(int(POS[a]),int(POS[b])) for a,b in PAIRS if (PT[a]==PT[b])!=(c[a]==c[b])]
print("forced equal",fe,"forced unequal",len(fu))
eqall=(K[:,PI]==K[:,PJ]).all(0); neall=(K[:,PI]!=K[:,PJ]).all(0)
print("empirically always equal",int(eqall.sum()),"always unequal",int(neall.sum()))
# vig/vb negation
vig=[i for i,l in enumerate(labels) if l[2]=="vigenere"]
assert all(labels[i+2][2]=="variant-beaufort" and labels[i+2][:2]==labels[i][:2] for i in vig)
print("VB == -Vig:", bool(((K[vig]+K[[i+2 for i in vig]])%26==0).all()))
# distinct key vectors up to affine k->u k+v (u unit)
units=[u for u in range(26) if np.gcd(u,26)==1]
canon=set()
for t in range(len(labels)):
    best=None
    for u in units:
        for v in range(26):
            vec=tuple(((u*K[t]+v)%26).tolist())
            if best is None or vec<best: best=vec
    canon.add(best)
print("distinct up to affine:",len(canon))
canon2=set()
for t in range(len(labels)):
    best=min(tuple(((K[t]+v)%26).tolist()) for v in range(26)); canon2.add(best)
print("distinct up to shift only:",len(canon2), "distinct raw:", len(set(map(tuple,K.tolist()))))
