import sys, statistics as st, json
lines=open(sys.argv[1]).read().splitlines()
cells=[l for l in lines if l.startswith("CELLS")][0].split("\t")[1].split(",")
k4={"within m26 r7 affine":9}
rows=[l.split("\t") for l in lines if l.startswith("SEED")]
und=any('u' in r[3] for r in rows)
print("undecided present:",und)
md=[int(r[2]) for r in rows]
print("maxdigits null: max",max(md),"count>=18",sum(m>=18 for m in md),"count==24",sum(m==24 for m in md))
out={}
for i,c in enumerate(cells):
    v=[int(r[3].split(",")[i]) for r in rows]
    obs=k4.get(c,0)
    b=sum(x>=obs for x in v)
    out[c]=dict(mean=st.mean(v),sd=st.pstdev(v),sdsample=st.stdev(v),max=max(v),nonzero=sum(x>0 for x in v),ge_obs=b,p=(b+1)/(len(v)+1))
    if max(v)>0 or obs>0: print(c,out[c])
json.dump(out,open(sys.argv[2],"w"),indent=1)
