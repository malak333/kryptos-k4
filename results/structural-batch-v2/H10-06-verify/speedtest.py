import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import time, numpy as np, json
from vcore import *
labels, table = build_tableaux()
t=time.time()
for s in range(1,11): sm=summary(stats(keys_for(table, shuffled(CT,s))))
print("per shuffle", (time.time()-t)/10)
print(json.dumps(summary(stats(keys_for(table, CT)))))
N0=np.load('null200.npy'); r=json.load(open('null_result.json'))
chk=[[summary(stats(keys_for(table, shuffled(CT,s))))[n] for n in r['names']] for s in (1,2,3)]
print("reproduces stored null rows:", bool((np.array(chk)==N0[:3]).all()))
