"""Reference Chaocipher (Rubin 2010) + registered alphabets for H9-07."""
import sys
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KEYWORDS = ["KRYPTOS","PALIMPSEST","ABSCISSA","IQLUSION","UNDERGRUUND","DIGETAL","SHADOW","LUCID",
 "MEMORY","INVISIBLE","LAYERTWO","SANBORN","SCHEIDT","LANGLEY","BERLIN","CLOCK","BERLINCLOCK",
 "WORLDCLOCK","WELTZEITUHR","URANIA","ALEXANDERPLATZ","MENGENLEHREUHR","NORTHEAST","EASTNORTHEAST",
 "COMPASS","LODESTONE","MAGNETIC","EGYPT","CAIRO","GIZA","PYRAMID","TUTANKHAMUN","CARTER",
 "HOWARDCARTER","BERLINWALL","ENIGMA"]  # copied from src/eliminate.rs KEYWORDS

def from_keyword(kw):
    order = []
    for ch in kw.upper() + STD:
        if ch.isalpha() and ch not in order:
            order.append(ch)
    return "".join(order)

def registered_alphabets():
    out = [("standard", STD)]
    for kw in KEYWORDS:
        a = from_keyword(kw)
        if not any(a == b for _, b in out):
            out.append((kw.lower(), a))
    return out

def base_alphabets():
    regs = registered_alphabets()
    return [(n, a) for n, a in regs] + [(n + "-rev", a[::-1]) for n, a in regs]

def permute_left(w, c):
    i = w.index(c); w = w[i:] + w[:i]
    return w[0] + w[2:14] + w[1] + w[14:]

def permute_right(w, p):
    i = w.index(p); w = w[i:] + w[:i]
    w = w[1:] + w[:1]
    return w[:2] + w[3:14] + w[2] + w[14:]

def encrypt(left, right, pt):
    out = []
    for p in pt:
        j = right.index(p); c = left[j]; out.append(c)
        left = permute_left(left, c); right = permute_right(right, p)
    return "".join(out)

def decrypt(left, right, ct):
    out = []
    for c in ct:
        j = left.index(c); p = right[j]; out.append(p)
        left = permute_left(left, c); right = permute_right(right, p)
    return "".join(out)

if __name__ == "__main__":
    L, R = "HXUCZVAMDSLKPEFJRIGTWOBNYQ", "PTLNBQDEOYSFAVZKGJRIHWXUMC"
    pt, ct = "WELLDONEISBETTERTHANWELLSAID", "OAHQHCNYNXTSZJRRHJBYHQKSOUJY"
    e = encrypt(L, R, pt); d = decrypt(L, R, ct)
    print("enc", e, e == ct); print("dec", d, d == pt)
    ba = base_alphabets(); print(len(registered_alphabets()), "registered;", len(ba), "base;",
        len(set(a for _, a in ba)), "distinct base strings")
