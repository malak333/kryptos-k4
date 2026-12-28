import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, json
from vcore import *
labels, table = build_tableaux()
K = keys_for(table, CT)
surv=[]
for t in range(len(labels)):
    for p in range(1,27):
        m=np.array([(POS[a]-POS[b])%p==0 for a,b in PAIRS])
        if (K[t,PI[m]]==K[t,PJ[m]]).all(): surv.append((t,p))
S=set(surv)
from collections import Counter
print("survivors",len(surv), Counter(labels[t][2] for t,_ in surv))
v=[(t,p) for t,p in surv if labels[t][2]=="vigenere"]
print("vig with VB twin:", sum((t+2,p) in S for t,p in v), "of", len(v))
print("by period", sorted(Counter(p for _,p in surv).items()))
r=json.load(open("/Users/michaelnobile/Antigravity/Ciphers/results/eliminations/anchor-elimination-v6/result.json"))
print([s for s in r["families"][0]["top_survivors"]][:4])
