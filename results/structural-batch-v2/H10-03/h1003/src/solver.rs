//! Independent exact solver for Quagmire I-IV with arbitrary alphabets.
//!
//! Written for H10-03 without reusing `src/quagmire_search.rs`. It is a
//! finite-domain constraint search: every alphabet position and every column
//! key is a variable with a 26-bit domain; each anchor is a ternary equation
//! (Vigenere: C[c] = P[p] + k[col]; Beaufort: C[c] = k[col] - P[p]); each mixed
//! alphabet is an all-different constraint. Propagation is full arc
//! consistency on the ternary equations (sumsets of domains) plus singleton
//! removal for all-different. Branching is smallest-domain-first over letters
//! and keys alike. Variant Beaufort is Vigenere with the key negated, so it has
//! the same feasibility as Vigenere.

pub const FULL: u32 = (1 << 26) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    I,
    II,
    III,
    IV,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SSign {
    Vig,
    Beau,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Solvable,
    Impossible,
    Undecided,
}

#[inline]
fn rot(m: u32, t: u32) -> u32 {
    let t = t % 26;
    if t == 0 {
        m
    } else {
        ((m << t) | (m >> (26 - t))) & FULL
    }
}

#[inline]
fn neg(m: u32) -> u32 {
    let mut r = 0;
    let mut x = m;
    while x != 0 {
        let v = x.trailing_zeros();
        r |= 1 << ((26 - v) % 26);
        x &= x - 1;
    }
    r
}

/// {x + y mod 26 : x in a, y in b}
#[inline]
fn sumset(a: u32, b: u32) -> u32 {
    let (small, big) = if a.count_ones() <= b.count_ones() { (a, b) } else { (b, a) };
    let mut r = 0;
    let mut m = small;
    while m != 0 {
        let x = m.trailing_zeros();
        r |= rot(big, x);
        if r == FULL {
            break;
        }
        m &= m - 1;
    }
    r
}

#[inline]
fn diffset(a: u32, b: u32) -> u32 {
    sumset(a, neg(b))
}

pub struct Problem {
    /// (cipher var, plain var, key var)
    eqs: Vec<(usize, usize, usize)>,
    sign: SSign,
    /// Quagmire III: one alphabet on both sides.
    shared: bool,
    /// Some column maps one letter to two (or two to one): no tableau fits.
    trivially_impossible: bool,
    nvars: usize,
    /// all-different groups (mixed alphabets only)
    groups: Vec<Vec<usize>>,
    init: Vec<u32>,
    pub nodes: u64,
    budget: u64,
    pub solution: Option<Vec<u32>>,
}

/// anchors: (column, plain, cipher). Only columns with >= 2 anchors are kept.
pub fn build(anchors: &[(usize, u8, u8)], period: usize, kind: Kind, sign: SSign, budget: u64) -> Problem {
    let mut count = vec![0usize; period];
    for &(col, _, _) in anchors {
        count[col % period] += 1;
    }
    // compress the kept columns
    let mut colmap = vec![usize::MAX; period];
    let mut ncol = 0;
    for c in 0..period {
        if count[c] >= 2 {
            colmap[c] = ncol;
            ncol += 1;
        }
    }
    let cvar = |l: u8| -> usize {
        match kind {
            Kind::III => l as usize,
            _ => 26 + l as usize,
        }
    };
    let eqs: Vec<(usize, usize, usize)> = anchors
        .iter()
        .filter(|a| count[a.0 % period] >= 2)
        .map(|&(col, p, c)| (cvar(c), p as usize, 52 + colmap[col % period]))
        .collect();
    let nvars = 52 + ncol;
    let mut init = vec![FULL; nvars];
    // Fixed standard sides.
    if kind == Kind::I {
        for l in 0..26 {
            init[26 + l] = 1 << l;
        }
    }
    if kind == Kind::II {
        for l in 0..26 {
            init[l] = 1 << l;
        }
    }
    // Used letters per side.
    let mut used_p = [false; 26];
    let mut used_c = [false; 52];
    for &(cv, pv, _) in &eqs {
        used_p[pv] = true;
        if cv >= 26 {
            used_c[cv] = true;
        } else {
            used_p[cv] = true;
        }
    }
    let mut groups = Vec::new();
    match kind {
        Kind::I | Kind::III => {
            groups.push((0..26).filter(|&l| used_p[l]).collect::<Vec<_>>());
        }
        Kind::II => {
            groups.push((26..52).filter(|&l| used_c[l]).collect::<Vec<_>>());
        }
        Kind::IV => {
            groups.push((0..26).filter(|&l| used_p[l]).collect::<Vec<_>>());
            groups.push((26..52).filter(|&l| used_c[l]).collect::<Vec<_>>());
        }
    }
    // Symmetry: a translation of a mixed alphabet is absorbed by the keys
    // (Vigenere: k -> k -/+ t; Beaufort: k -> k + t), so one letter of each
    // mixed alphabet may be fixed at 0.
    if let Some(&(cv, pv, _)) = eqs.first() {
        match kind {
            Kind::I | Kind::III => init[pv] = 1,
            Kind::II => init[cv] = 1,
            Kind::IV => {
                init[pv] = 1;
                init[cv] = 1;
            }
        }
    }
    // Per-column bijection (necessary for every tableau cipher).
    let mut fwd = vec![[u8::MAX; 26]; period];
    let mut bwd = vec![[u8::MAX; 26]; period];
    let mut trivially_impossible = false;
    for &(col, p, c) in anchors {
        let col = col % period;
        if (fwd[col][p as usize] != u8::MAX && fwd[col][p as usize] != c)
            || (bwd[col][c as usize] != u8::MAX && bwd[col][c as usize] != p)
        {
            trivially_impossible = true;
        }
        fwd[col][p as usize] = c;
        bwd[col][c as usize] = p;
    }
    Problem { eqs, sign, shared: kind == Kind::III, trivially_impossible, nvars, groups, init, nodes: 0, budget, solution: None }
}

impl Problem {
    fn propagate(&self, d: &mut [u32]) -> bool {
        loop {
            let mut changed = false;
            for &(cv, pv, kv) in &self.eqs {
                if cv == pv {
                    let x = d[cv];
                    let k = d[kv];
                    let (nx, nk) = match self.sign {
                        SSign::Vig => (x, k & 1),
                        SSign::Beau => {
                            // k = 2x
                            let mut twice = 0u32;
                            let mut back = 0u32;
                            let mut m = x;
                            while m != 0 {
                                let v = m.trailing_zeros();
                                let t = (2 * v) % 26;
                                twice |= 1 << t;
                                if k & (1 << t) != 0 {
                                    back |= 1 << v;
                                }
                                m &= m - 1;
                            }
                            (back, k & twice)
                        }
                    };
                    if nx == 0 || nk == 0 {
                        return false;
                    }
                    if nx != x || nk != k {
                        d[cv] = nx;
                        d[kv] = nk;
                        changed = true;
                    }
                    continue;
                }
                let (c, p, mut k) = (d[cv], d[pv], d[kv]);
                if self.shared && self.sign == SSign::Vig && k & 1 != 0 {
                    // One injective alphabet, two different letters: key 0
                    // would force M(c) = M(p).
                    k &= !1;
                    if k == 0 {
                        return false;
                    }
                }
                let (nc, np, nk) = match self.sign {
                    // C = P + K
                    SSign::Vig => {
                        let nc = c & sumset(p, k);
                        let np = p & diffset(nc, k);
                        let nk = k & diffset(nc, np);
                        (nc, np, nk)
                    }
                    // K = C + P
                    SSign::Beau => {
                        let nk = k & sumset(c, p);
                        let nc = c & diffset(nk, p);
                        let np = p & diffset(nk, nc);
                        (nc, np, nk)
                    }
                };
                if nc == 0 || np == 0 || nk == 0 {
                    return false;
                }
                if nc != c || np != p || nk != k {
                    d[cv] = nc;
                    d[pv] = np;
                    d[kv] = nk;
                    changed = true;
                }
            }
            for g in &self.groups {
                for &v in g {
                    let dv = d[v];
                    if dv.count_ones() == 1 {
                        for &u in g {
                            if u != v && d[u] & dv != 0 {
                                d[u] &= !dv;
                                if d[u] == 0 {
                                    return false;
                                }
                                changed = true;
                            }
                        }
                    }
                }
                // Pigeonhole: the union of domains must cover the group.
                let mut uni = 0u32;
                for &u in g {
                    uni |= d[u];
                }
                if (uni.count_ones() as usize) < g.len() {
                    return false;
                }
            }
            if !changed {
                return true;
            }
        }
    }

    fn verify(&self, d: &[u32]) -> bool {
        let val = |v: usize| -> Option<u32> {
            if d[v].count_ones() == 1 { Some(d[v].trailing_zeros()) } else { None }
        };
        for &(cv, pv, kv) in &self.eqs {
            let (Some(c), Some(p), Some(k)) = (val(cv), val(pv), val(kv)) else {
                return false;
            };
            let ok = match self.sign {
                SSign::Vig => (p + k) % 26 == c,
                SSign::Beau => (k + 26 - p) % 26 == c,
            };
            if !ok {
                return false;
            }
        }
        for g in &self.groups {
            let mut seen = 0u32;
            for &u in g {
                let Some(x) = val(u) else { return false };
                if seen & (1 << x) != 0 {
                    return false;
                }
                seen |= 1 << x;
            }
        }
        true
    }

    fn relevant(&self) -> Vec<usize> {
        let mut v: Vec<usize> = self.eqs.iter().flat_map(|&(c, p, k)| [c, p, k]).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    fn dfs(&mut self, d: &mut Vec<u32>, rel: &[usize]) -> Option<bool> {
        self.nodes += 1;
        if self.nodes > self.budget {
            return None;
        }
        // Branch on alphabet letters only (every kept column has two or more
        // equations, so the keys follow from the letters). Prefer the letter
        // meeting the most fixed variables in its equations, then the
        // smallest domain.
        let mut best: Option<(i32, u32, usize)> = None;
        for &v in rel {
            if v >= 52 {
                continue;
            }
            let n = d[v].count_ones();
            if n <= 1 {
                continue;
            }
            let mut conn = 0i32;
            for &(c, p, k) in &self.eqs {
                if c == v || p == v {
                    let fixed = [c, p, k].iter().filter(|&&u| u != v && d[u].count_ones() == 1).count();
                    conn += fixed as i32;
                }
            }
            if best.is_none_or(|(bc, bn, _)| conn > bc || (conn == bc && n < bn)) {
                best = Some((conn, n, v));
            }
        }
        if best.is_none() {
            // All letters fixed; keys must be singletons by propagation, but
            // branch on any remaining key to stay complete.
            for &v in rel {
                if d[v].count_ones() > 1 {
                    best = Some((0, d[v].count_ones(), v));
                    break;
                }
            }
        }
        let Some((_, _, var)) = best else {
            if self.verify(d) {
                self.solution = Some(d.clone());
                return Some(true);
            }
            panic!("all singletons after propagation but verification failed");
        };
        let mut m = d[var];
        while m != 0 {
            let x = m.trailing_zeros();
            m &= m - 1;
            let mut nd = d.clone();
            nd[var] = 1 << x;
            if self.propagate(&mut nd) {
                match self.dfs(&mut nd, rel) {
                    Some(true) => return Some(true),
                    None => return None,
                    Some(false) => {}
                }
            }
        }
        Some(false)
    }

    pub fn solve(&mut self) -> Verdict {
        if self.trivially_impossible {
            return Verdict::Impossible;
        }
        if self.eqs.is_empty() {
            return Verdict::Solvable;
        }
        let mut d = self.init.clone();
        assert_eq!(d.len(), self.nvars);
        if !self.propagate(&mut d) {
            return Verdict::Impossible;
        }
        let rel = self.relevant();
        match self.dfs(&mut d, &rel) {
            Some(true) => Verdict::Solvable,
            Some(false) => Verdict::Impossible,
            None => Verdict::Undecided,
        }
    }
}
