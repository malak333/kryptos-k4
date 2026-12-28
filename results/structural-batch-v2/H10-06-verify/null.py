import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, json, sys, time
from vcore import *
labels, table = build_tableaux()
obs = summary(stats(keys_for(table, CT)))
names = list(obs)
def run(seeds):
    rows=[]
    for s in seeds:
        rows.append([summary(stats(keys_for(table, shuffled(CT, s))))[n] for n in names])
    return np.array(rows)
t=time.time()
N0=run(range(1,201)); t1=time.time()-t
next_ext=int(sys.argv[1]) if len(sys.argv)>1 else 0
NE=run(range(201,201+next_ext)) if next_ext else None
def pv(null,o): 
    b=int((null>=o).sum()); return b, (b+1)/(len(null)+1), b/len(null)
res={"observed":obs,"time_200_s":t1,"null200":{},"ext":{}}
for j,n in enumerate(names):
    b,p1,p0=pv(N0[:,j],obs[n])
    res["null200"][n]=dict(mean=float(N0[:,j].mean()),sd=float(N0[:,j].std(ddof=1)),b=b,p_plus1=p1,p_raw=p0)
    if NE is not None:
        b,p1,p0=pv(NE[:,j],obs[n]); res["ext"][n]=dict(mean=float(NE[:,j].mean()),sd=float(NE[:,j].std(ddof=1)),b=b,p_plus1=p1)
# Westfall-Young single-step min-p over the stats, using ext null if present
NN = NE if NE is not None else N0
# empirical p of each null replicate for each stat (rank-based, >=)
M=NN.shape[0]
P=np.empty_like(NN,dtype=float)
for j in range(NN.shape[1]):
    col=NN[:,j]; srt=np.sort(col)
    P[:,j]=(M-np.searchsorted(srt,col,side='left'))/M
minp=P.min(1)
pobs=np.array([((NN[:,j]>=obs[n]).sum())/M for j,n in enumerate(names)])
res["westfall_young"]={n:float((minp<=pobs[j]).mean()) for j,n in enumerate(names)}
res["min_raw_p"]=float(pobs.min()); res["frac_null_minp_le_obs_min"]=float((minp<=pobs.min()).mean())
res["names"]=names
np.save("null200.npy",N0)
if NE is not None: np.save("null_ext.npy",NE)
json.dump(res,open("null_result.json","w"),indent=1)
print(json.dumps(res,indent=1))
