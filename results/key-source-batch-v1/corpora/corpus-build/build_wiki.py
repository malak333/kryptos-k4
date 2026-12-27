import re, sys, hashlib, html, itertools
w = open(sys.argv[1], encoding='utf-8').read()
T = {'k1k3-plain': '84d4ad42279e8899e5bebefd4adbd98608a2345c9a0ab0b5d148680849676813',
     'k1k3-cipher': '23e71c225898eb2776995eebd5a190221cd4c38b7f8a5c5db743845ada9bcf85',
     'tableau': '14fc954ea275107889ea1b188149bc5c3b8dda2ecbee40dd22dcff7ca3ab39cc'}
L = lambda t: re.sub('[^A-Z]', '', t.upper())
pres = re.findall(r'<pre>(.*?)</pre>', w, re.S)
bqs = re.findall(r'<blockquote>(.*?)</blockquote>', w, re.S)
cands = {}
cipher_raw = pres[0].split('OBKR')[0]
for k, txt in {'cipher-letters': L(cipher_raw)}.items(): cands.setdefault('k1k3-cipher', []).append((k, txt))
tab = pres[1]
for name, t in [('raw', tab), ('unescaped', html.unescape(tab)), ('no-nbsp', tab.replace('&nbsp;', ''))]:
    cands.setdefault('tableau', []).append((name, L(t)))
strip = lambda b: re.sub(r'<!--.*?-->', '', b, flags=re.S)
for n in range(1, len(bqs) + 1):
    for combo in itertools.combinations(range(len(bqs)), 3):
        for nm, f in [('strip', strip), ('raw', lambda b: b), ('refs', lambda b: re.sub(r'<ref.*?(</ref>|/>)', '', strip(b), flags=re.S))]:
            cands.setdefault('k1k3-plain', []).append((f'{combo}-{nm}', L(''.join(f(bqs[i]) for i in combo))))
    break
for k, lst in cands.items():
    seen = set()
    for nm, s in lst:
        for suffix in ('', '\n'):
            h = hashlib.sha256((s + suffix).encode()).hexdigest()
            if (nm, suffix) in seen: continue
            seen.add((nm, suffix))
            if h == T[k]: print('MATCH', k, nm, repr(suffix), len(s)); open(f'{sys.argv[2]}/{k}.txt', 'w').write(s + suffix)
    print(k, sorted(set(len(s) for _, s in lst))[:12])
print(len(bqs), [L(strip(b))[:20] for b in bqs])
