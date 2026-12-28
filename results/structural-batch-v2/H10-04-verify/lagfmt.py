import json,sys
def rng(xs):
    xs=sorted(xs); out=[]; i=0
    while i<len(xs):
        j=i
        while j+1<len(xs) and xs[j+1]==xs[j]+1: j+=1
        out.append(f"{xs[i]}" if i==j else f"{xs[i]}-{xs[j]}"); i=j+1
    return ",".join(out)
for l in open(sys.argv[1]):
    d=json.loads(l)
    lags=[tuple(map(int,x.split(':'))) for x in d['k4_lags'].strip(',').split(',')]
    print(d['cell'],d['sign'],'solvable',d['k4_solvable'], 'undecided', [a for a,r,c in lags if r==2])
    print('  impossible:',rng([a for a,r,c in lags if r==0]))
    print('  solvable w/checks:',' '.join(f"{a}({c})" for a,r,c in lags if r==1 and c>0))
    print('  vacuous:',rng([a for a,r,c in lags if c==0]))
