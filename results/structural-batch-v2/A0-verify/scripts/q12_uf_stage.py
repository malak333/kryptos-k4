# For Quagmire I/II (each sign), decide by weighted union-find alone (necessary
# condition): contradiction, or two letters at one offset in a component.
# Compare with the exact verdicts from the Rust DFS (k4_dfs.jsonl).
import json, sys
CT="OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
RUNS=[(21,"EASTNORTHEAST"),(63,"BERLINCLOCK")]
A=[(s+j,ord(w[j])-65,ord(CT[s+j])-65) for s,w in RUNS for j in range(len(w))]
def uf_ok(kind,sign,p):
    # nodes: letters 0..25, column keys 26..; relation val(a)-val(b)=d
    par=list(range(26+p)); off=[0]*(26+p)
    def find(x):
        if par[x]==x: return x,0
        r,o=find(par[x]); par[x]=r; off[x]=(off[x]+o)%26; return r,off[x]
    for pos,pl,c in A:
        col=26+pos%p
        # write the encryption equation as X + s*K = w
        if kind=='I':   # S(c) = comb(P(p),k)
            X=pl; s,w={'vig':(1,c),'beau':(-1,-c),'var':(-1,c)}[sign]
        else:           # C(c) = comb(S(p),k)
            X=c;  s,w={'vig':(-1,pl),'beau':(1,pl),'var':(1,pl)}[sign]
            # vig: C = p + k -> C - k = p ; beau: C = k - p -> C - k = -p -> use s=-1,w=-p
            if sign=='beau': s,w=-1,-pl
            if sign=='var': s,w=1,pl      # C = p - k -> C + k = p
        # X + s*K = w. Let node value of col be y = -s*K  =>  X - y = w
        rx,ox=find(X); ry,oy=find(col)
        if rx==ry:
            if (ox-oy)%26!=w%26: return False
        else:
            par[rx]=ry; off[rx]=(oy+w-ox)%26
    seen={}
    for l in range(26):
        r,o=find(l)
        if (r,o) in seen: return False
        seen[(r,o)]=l
    return True
def rng(v):
    out=[];i=0
    while i<len(v):
        j=i
        while j+1<len(v) and v[j+1]==v[j]+1: j+=1
        out.append(str(v[i]) if i==j else f"{v[i]}-{v[j]}"); i=j+1
    return ",".join(out)
exact={}
for line in open(sys.argv[1]):
    d=json.loads(line)
    if 'family' in d: exact[(d['family'],d['sign'])]=d['impossible']
res={}
for kind,F in (('I','Q1'),('II','Q2')):
    for sign in ('vig','beau','var'):
        imp=[p for p in range(1,97) if not uf_ok(kind,sign,p)]
        res[f"{F}-{sign}"]={'uf_only_impossible':rng(imp),'exact_impossible':exact[(F,sign)],'equal':rng(imp)==exact[(F,sign)]}
json.dump(res,sys.stdout,indent=1);print()
