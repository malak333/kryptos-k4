# Empirical null for the number of registered tableaux with >=18 of 24 anchor keys in 0..9.
# Uses numpy permutations (seed 1..200 via numpy default_rng), not ChaCha8, so seeds differ from the Rust null.
import numpy as np
CT="OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
KW=["KRYPTOS","PALIMPSEST","ABSCISSA","IQLUSION","UNDERGRUUND","DIGETAL","SHADOW","LUCID","MEMORY","INVISIBLE","LAYERTWO","SANBORN","SCHEIDT","LANGLEY","BERLIN","CLOCK","BERLINCLOCK","WORLDCLOCK","WELTZEITUHR","URANIA","ALEXANDERPLATZ","MENGENLEHREUHR","NORTHEAST","EASTNORTHEAST","COMPASS","LODESTONE","MAGNETIC","EGYPT","CAIRO","GIZA","PYRAMID","TUTANKHAMUN","CARTER","HOWARDCARTER","BERLINWALL","ENIGMA"]
def alpha(w):
    o=[]
    for ch in w+"ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        x=ord(ch)-65
        if x not in o:o.append(x)
    pos=[0]*26
    for i,l in enumerate(o):pos[l]=i
    return pos
A=[alpha("")]
for w in KW:
    a=alpha(w)
    if a not in A:A.append(a)
A=np.array(A)  # letter->index
POS=list(range(21,34))+list(range(63,74))
PT=np.array([ord(c)-65 for c in "EASTNORTHEASTBERLINCLOCK"])
ct=np.array([ord(c)-65 for c in CT])
def counts(c):
    ca=c[POS]
    P=A[:,PT]  # 37x24
    C=A[:,ca]
    res=[]
    for s in range(3):
        if s==0:K=(C[None,:,:]-P[:,None,:])%26
        elif s==1:K=(C[None,:,:]+P[:,None,:])%26
        else:K=(P[:,None,:]-C[None,:,:])%26
        res.append((K<=9).sum(-1).ravel())
    return np.concatenate(res)
k=counts(ct); print("K4: tableaux>=18:",(k>=18).sum(),"max",k.max(),"all24:",(k==24).sum())
vals=[];mx=[]
for s in range(1,201):
    rng=np.random.default_rng(s); c=rng.permutation(ct); d=counts(c); vals.append((d>=18).sum()); mx.append(d.max())
vals=np.array(vals);mx=np.array(mx)
print("null mean tableaux>=18:",vals.mean(),"P(count>=2):",(vals>=2).mean(),"max of max:",mx.max(),"any 24:",(mx==24).sum())
