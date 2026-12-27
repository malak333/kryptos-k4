"""Re-derive german-v1.txt from raw pg5323.txt per the addendum rule and compare."""
import sys, hashlib, re
raw_path, pinned_path = sys.argv[1], sys.argv[2]
raw = open(raw_path, 'rb').read()
print('raw sha256', hashlib.sha256(raw).hexdigest())
t = raw.decode('utf-8-sig')
s = t.index('*** START'); s = t.index('\n', s) + 1
e = t.index('*** END')
body = t[s:e]
for a, b in [('Ä','AE'),('Ö','OE'),('Ü','UE'),('ä','ae'),('ö','oe'),('ü','ue'),('ß','ss')]:
    body = body.replace(a, b)
letters = re.sub('[^A-Z]', '', body.upper())
pinned = open(pinned_path).read()
print('rederived letters', len(letters), 'pinned', len(pinned), 'identical', letters == pinned)
print('pinned sha256', hashlib.sha256(pinned.encode()).hexdigest())
