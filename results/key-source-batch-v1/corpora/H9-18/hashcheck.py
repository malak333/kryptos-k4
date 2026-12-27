import hashlib, sys
C = "<corpus dir>/"
def letters(b): return bytes(x & ~32 for x in b if (65 <= (x & ~32) <= 90) and chr(x).isascii() and chr(x).isalpha())
for f in ["k1k3-plain", "k1k3-cipher", "tableau", "carter-v1"]:
    fw = open(C + f + ".txt", "rb").read(); rv = open(C + f + "-reversed.txt", "rb").read()
    L = letters(fw); R = letters(rv)
    print(f, len(L), len(R), "rev-file letters == reversed(fwd letters):", R == L[::-1])
    for name, data in [("rev", L[::-1]), ("rev+nl", L[::-1] + b"\n"), ("revfile", rv)]:
        print("   ", name, hashlib.sha256(data).hexdigest()[:8])
