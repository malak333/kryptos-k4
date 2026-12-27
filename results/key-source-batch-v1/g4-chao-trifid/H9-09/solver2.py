"""Independent second solver for H9-09: backtrack over union-find class VALUES (not symbol placements),
then check completion by bipartite matching of partially-determined symbols to unused cells."""
import itertools
CELLS = [(c // 9, (c // 3) % 3, c % 3) for c in range(27)]
def solve2(cls):
    from collections import Counter
    size = Counter(cls)
    big = sorted({c for c in cls if size[c] > 1}, key=lambda c: -size[c])
    # symbols whose 3 coords are all in non-singleton classes are 'determined' once classes are valued
    det = [s for s in range(27) if all(size[cls[3*s+u]] > 1 for u in range(3))]
    part = [s for s in range(27) if s not in det and any(size[cls[3*s+u]] > 1 for u in range(3))]
    # for pruning: for each class index position k, the determined symbols that become complete after valuing big[:k+1]
    order = {c: i for i, c in enumerate(big)}
    complete_at = {}
    for s in det:
        k = max(order[cls[3*s+u]] for u in range(3)); complete_at.setdefault(k, []).append(s)
    val = {}
    def matching_ok():
        used = {tuple(val[cls[3*s+u]] for u in range(3)) for s in det}
        free = [c for c in range(27) if CELLS[c] not in used]
        adj = []
        for s in part:
            adj.append([i for i, c in enumerate(free) if all(size[cls[3*s+u]] == 1 or val[cls[3*s+u]] == CELLS[c][u] for u in range(3))])
        match = {}
        def aug(i, seen):
            for j in adj[i]:
                if j in seen: continue
                seen.add(j)
                if j not in match or aug(match[j], seen): match[j] = i; return True
            return False
        return all(aug(i, set()) for i in range(len(part)))
    def rec(k, seen):
        if k == len(big): return matching_ok()
        for v in range(3):
            val[big[k]] = v; ok = True; added = []
            for s in complete_at.get(k, []):
                t = tuple(val[cls[3*s+u]] for u in range(3))
                if t in seen: ok = False; break
                seen.add(t); added.append(t)
            if ok and rec(k + 1, seen): return True
            for t in added: seen.discard(t)
            del val[big[k]]
        return False
    return rec(0, set())
