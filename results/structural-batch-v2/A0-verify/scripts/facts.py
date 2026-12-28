# Independent structural facts and Q3 witness checks (A0 verifier). Python stdlib only.
import json, collections, sys
CT="OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
RUNS=[(21,"EASTNORTHEAST"),(63,"BERLINCLOCK")]
A=[(s+j,w[j],CT[s+j]) for s,w in RUNS for j in range(len(w))]
out={}
out['ct_len']=len(CT); out['ct_alpha']=CT.isalpha() and CT.isupper()
out['anchor_ct']={"EAST":CT[21:25],"NORTHEAST":CT[25:34],"BERLIN":CT[63:69],"CLOCK":CT[69:74]}
need=collections.Counter(p for _,p,_ in A); have=collections.Counter(CT)
out['transposition_shortfall']={l:(need[l],have[l]) for l in need if need[l]>have[l]}
out['self_encryption_one_based']=[(i+1,p) for i,p,c in A if p==c]
pairs=collections.defaultdict(list)
for i,p,c in A: pairs[(p,c)].append(i+1)
out['repeated_pairs_one_based']={f"{p}->{c}":v for (p,c),v in pairs.items() if len(v)>1}
out['W_one_based']=[i+1 for i,ch in enumerate(CT) if ch=='W']
out['DIAWINFBN_one_based']=CT.find('DIAWINFBN')+1
# Q3 Vig self-encryption rule per period: column containing a self pair and a non-self pair
rule={}
for p in range(1,97):
    hits=[(a[0]+1,b[0]+1) for a in A if a[1]==a[2] for b in A if b[1]!=b[2] and a[0]%p==b[0]%p]
    if hits: rule[p]=hits[0]
out['q3vig_selfrule_periods']=sorted(rule)
out['q3vig_selfrule_example_one_based']={p:rule[p] for p in (12,24,26,31,40,42,52) if p in rule}
# Q3 Vig witness check: alphabet string lists letters by index (index i -> letter W[i])
def q3_check(W,p,sign):
    M={ch:i for i,ch in enumerate(W)}; assert sorted(W)==[chr(65+i) for i in range(26)]
    key={}
    for i,pl,c in A:
        k=(M[c]-M[pl])%26 if sign=='vig' else (M[pl]-M[c])%26
        if key.setdefault(i%p,k)!=k: return False
    return True
out['analyst_q3_witness_ok']={
 '30':q3_check("TSBNZYXWVURQPOMLKJIHGFEDCA",30,'vig'),
 '41':q3_check("ALBNSREYTIPGHVMQOCZKXFWUJD",41,'vig')}
# the other reading: alphabet string as letter -> index (W[i] has index ... inverse)
def inv(W):
    r=['?']*26
    for i,ch in enumerate(W): pass
    return W
# period 24 proof
out['p24']={'pos74_zero73':(CT[73],"BERLINCLOCK"[73-63]),'pos26_zero25':("EASTNORTHEAST"[25-21],CT[25]),'cols':(73%24,25%24)}
json.dump(out,sys.stdout,indent=1,default=str); print()
