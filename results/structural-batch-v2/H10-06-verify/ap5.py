import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from vcore import *
labels, table = build_tableaux()
K = keys_for(table, CT)
st = stats(K)
# 5-term windows
W5=[]
S=set(POS.tolist())
for a in POS:
    for s in range(1,97):
        q=[a+s*t for t in range(5)]
        if all(x in S for x in q): W5.append([IDX[x] for x in q])
W5=np.array(W5); d=[(K[:,W5[:,j+1]]-K[:,W5[:,j]])%26 for j in range(4)]
m=(d[0]==d[1])&(d[1]==d[2])&(d[2]==d[3])
print("5-term windows",len(W5),"K4 5-term APs total",int(m.sum()))
for t in np.nonzero(st["AP"]>=2)[0][:20]: print(labels[t], int(st["AP"][t]))
print("tableaux with AP>=1:", int((st["AP"]>=1).sum()), " >=2:", int((st["AP"]>=2).sum()), " >=3:", int((st["AP"]>=3).sum()))
