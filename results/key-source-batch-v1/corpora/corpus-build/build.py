import re, sys, hashlib, unicodedata
dl, out = sys.argv[1], sys.argv[2]
def letters(t): return re.sub('[^A-Z]', '', t.upper())
def save(name, s):
    open(f'{out}/{name}.txt', 'w').write(s)
    print(name, len(s), hashlib.sha256(s.encode()).hexdigest())
save('carter-v1', letters(open(f'{dl}/carter/carter-vol1_djvu.txt', encoding='utf-8').read()))
