import sys, hashlib
raw = open(sys.argv[1], encoding='utf-8').read()
s = raw.index('*** START OF'); s = raw.index('\n', s) + 1
e = raw.index('*** END OF')
body = raw[s:e]
tr = {'Ä':'AE','Ö':'OE','Ü':'UE','ä':'ae','ö':'oe','ü':'ue','ß':'ss'}
out = []
for ch in body:
    ch = tr.get(ch, ch)
    for x in ch:
        if 'A' <= x.upper() <= 'Z' and x.isascii(): out.append(x.upper())
txt = ''.join(out)
pinned = open(sys.argv[2]).read()
print('mine', len(txt), hashlib.sha256(txt.encode()).hexdigest())
print('identical', txt == pinned)
# variant: include marker lines' letters
s2 = raw.index('*** START OF'); e2 = raw.index('\n', raw.index('*** END OF'))
print('marker-inclusive diff letters:', 'n/a')
