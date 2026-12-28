"""Third, pure-Python check of cells a, b, e-a, e-b (absolute-value partial injections)
on K4 and on a supplied list of ciphertexts. Independent of both Rust solvers."""
import json, sys
CT="OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
PT={}
for s,w in [(21,"EASTNORTHEAST"),(63,"BERLINCLOCK")]:
    for j,ch in enumerate(w): PT[s+j]=ord(ch)-65
def key(sign,p,c):  # c=p+k / c=k-p / c=p-k
    return {'vig':(c-p)%26,'beau':(c+p)%26,'var':(p-c)%26}[sign]
def plain(sign,k,c):
    return {'vig':(c-k)%26,'beau':(k-c)%26,'var':(c+k)%26}[sign]
def solvable(ct,cell,sign,L):
    m={}
    for i,p in PT.items():
        if i<L: continue
        if cell in('a','b'): kl=ct[i-L]
        else:
            if i-L not in PT: continue
            kl=PT[i-L]
        c=ct[i]
        if cell in('a','e-a'): letter,val=kl,key(sign,p,c)
        else: letter,val=p,plain(sign,kl,c)
        if m.setdefault(letter,val)!=val: return False
    return len(set(m.values()))==len(m)
def run(ct):
    ct=[ord(x)-65 for x in ct]
    return {(cell,s):[L for L in range(1,97) if solvable(ct,cell,s,L)] for cell in('a','b','e-a','e-b') for s in('vig','beau','var')}
if __name__=='__main__':
    k4=run(CT)
    out={'k4':{f"{a}|{b}":v for (a,b),v in k4.items()}}
    if len(sys.argv)>1:
        sh=json.load(open(sys.argv[1]))['shuffles']
        mins={}
        counts={}
        for s in sh:
            r=run(s['ciphertext'])
            for k,v in r.items():
                mins[k]=min(mins.get(k,999),min(v))
                counts.setdefault(k,[]).append(len(v))
        out['analyst_shuffles_min_solvable_lag']={f"{a}|{b}":v for (a,b),v in mins.items()}
        out['analyst_shuffles_counts']={f"{a}|{b}":v for (a,b),v in counts.items()}
    print(json.dumps(out))
