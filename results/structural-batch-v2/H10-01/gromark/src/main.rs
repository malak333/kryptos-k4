//! H10-01: Gromark (lagged-Fibonacci key) with arbitrary mixed alphabets.
//!
//! Stream: k[i] = k[i-L] + k[i-L+1] (mod m), enumerated by its L values at
//! zero-based positions 21..21+L-1 (the "window"); the recurrence is invertible,
//! so windows are in bijection with primers.
//!
//! Variants (sign g: Vig a+k, Beau k-a, Var a-k, all mod 26 on alphabet indices):
//!   G1  M(c) = g(S(p), k)      M free (cipher-side mixed alphabet, classic Gromark)
//!   G2  S(c) = g(P(p), k)      P free
//!   G3  M(c) = g(M(p), k)      one free alphabet both sides
//!   G4  C(c) = g(P(p), k)      two free alphabets
//!
//! Two independent exact counters:
//!   brute  - every window, exact check per window.
//!   linear - stream-independent necessary linear equations on the anchor keys
//!            (derived from the letter structure) are solved over GF(2)xGF(13)
//!            (m=26) or GF(2)xGF(5) (m=10); every solution gets the same exact check.
//! Both must give identical counts and identical order-independent hashes on K4.

use rand::seq::SliceRandom;
use rand::Rng;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

const CT_K4: &[u8; 97] = b"OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
const NA: usize = 24;
const MAXL: usize = 8;
const BUDGET: u64 = 2_000_000_000; // DFS nodes per stream before "undecided"

fn anchors() -> [(usize, u8); NA] {
    let mut a = [(0usize, 0u8); NA];
    let mut n = 0;
    for (start, w) in [(21usize, &b"EASTNORTHEAST"[..]), (63, &b"BERLINCLOCK"[..])] {
        for (i, ch) in w.iter().enumerate() {
            a[n] = (start + i, ch - b'A');
            n += 1;
        }
    }
    assert_eq!(n, NA);
    a
}

#[derive(Clone, Copy)]
struct Inst {
    p: [u8; NA],
    c: [u8; NA],
}

fn inst_from(ct: &[u8]) -> Inst {
    let a = anchors();
    let mut p = [0u8; NA];
    let mut c = [0u8; NA];
    for i in 0..NA {
        p[i] = a[i].1;
        c[i] = ct[a[i].0] - b'A';
    }
    Inst { p, c }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Var {
    G1,
    G2,
    G3,
    G4,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Sg {
    Vig,
    Beau,
    VarB,
}
const VARS: [Var; 4] = [Var::G1, Var::G2, Var::G3, Var::G4];
const SIGNS: [Sg; 3] = [Sg::Vig, Sg::Beau, Sg::VarB];

fn sname(s: Sg) -> &'static str {
    match s {
        Sg::Vig => "vigenere",
        Sg::Beau => "beaufort",
        Sg::VarB => "variant",
    }
}
fn vname(v: Var) -> &'static str {
    match v {
        Var::G1 => "G1",
        Var::G2 => "G2",
        Var::G3 => "G3",
        Var::G4 => "G4",
    }
}

fn cells() -> Vec<(Var, Sg)> {
    let mut v = Vec::new();
    for &a in &VARS {
        for &s in &SIGNS {
            v.push((a, s));
        }
    }
    v
}

fn mls() -> Vec<(u32, usize)> {
    let mut v = Vec::new();
    for l in 2..=8 {
        v.push((10u32, l));
    }
    for l in 2..=6 {
        v.push((26u32, l));
    }
    v
}

/// g(a, k): the sign combination on indices mod 26.
#[inline(always)]
fn g(s: Sg, a: u8, k: u8) -> u8 {
    match s {
        Sg::Vig => (a + k) % 26,
        Sg::Beau => (k + 26 - a) % 26,
        Sg::VarB => (a + 26 - k) % 26,
    }
}
/// Solve S(c) = g(u, k) for u.
#[inline(always)]
fn ginv(s: Sg, c: u8, k: u8) -> u8 {
    match s {
        Sg::Vig => (c + 26 - k) % 26,
        Sg::Beau => (k + 26 - c) % 26,
        Sg::VarB => (c + k) % 26,
    }
}

// ---------------------------------------------------------------- stream

/// Coefficient rows (mod m) of the anchor keys as linear forms in the window.
fn stream_rows(m: u32, l: usize) -> [[u32; MAXL]; NA] {
    let mut rows = vec![[0u32; MAXL]; 97];
    for j in 0..l {
        rows[21 + j][j] = 1;
    }
    for i in (21 + l)..97 {
        for t in 0..MAXL {
            rows[i][t] = (rows[i - l][t] + rows[i - l + 1][t]) % m;
        }
    }
    let a = anchors();
    let mut out = [[0u32; MAXL]; NA];
    for i in 0..NA {
        out[i] = rows[a[i].0];
    }
    out
}

/// Direct stream generation from a window (for independent verification).
fn stream_from_window(m: u32, l: usize, w: &[u8]) -> Vec<u8> {
    // values at positions 21.. ; extend forward to 96 and backward to 0.
    let mut s = vec![255u8; 97];
    for j in 0..l {
        s[21 + j] = w[j];
    }
    for i in (21 + l)..97 {
        s[i] = ((s[i - l] as u32 + s[i - l + 1] as u32) % m) as u8;
    }
    // backward: k[i-L] = k[i] - k[i-L+1]
    for i in (l..=20 + l).rev() {
        let v = (s[i] as u32 + m - s[i - l + 1] as u32) % m;
        s[i - l] = v as u8;
    }
    s
}

#[inline(always)]
fn keys_from_x(rows: &[[u32; MAXL]; NA], x: &[u8; MAXL], l: usize, m: u32) -> [u8; NA] {
    let mut k = [0u8; NA];
    for i in 0..NA {
        let mut acc = 0u32;
        for j in 0..l {
            acc += rows[i][j] * x[j] as u32;
        }
        k[i] = (acc % m) as u8;
    }
    k
}

// ---------------------------------------------------------------- checks

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Res {
    Fail,          // fails a necessary condition (G1/G2: the exact condition)
    NoCompletion,  // G3/G4: union-find consistent but no injective completion
    Undecided,     // G3/G4: completion search hit budget
    Fit,
}

fn check_g1(s: Sg, k: &[u8; NA], inst: &Inst) -> bool {
    let mut v2c = [255u8; 26];
    let mut c2v = [255u8; 26];
    for i in 0..NA {
        let v = g(s, inst.p[i], k[i]) as usize;
        let c = inst.c[i];
        if v2c[v] == 255 {
            if c2v[c as usize] != 255 {
                return false;
            }
            v2c[v] = c;
            c2v[c as usize] = v as u8;
        } else if v2c[v] != c {
            return false;
        }
    }
    true
}

fn check_g2(s: Sg, k: &[u8; NA], inst: &Inst) -> bool {
    let mut p2u = [255u8; 26];
    let mut u2p = [255u8; 26];
    for i in 0..NA {
        let u = ginv(s, inst.c[i], k[i]) as usize;
        let p = inst.p[i] as usize;
        if p2u[p] == 255 {
            if u2p[u] != 255 {
                return false;
            }
            p2u[p] = u as u8;
            u2p[u] = p as u8;
        } else if p2u[p] as usize != u {
            return false;
        }
    }
    true
}

const FULL: u32 = (1 << 26) - 1;

#[inline(always)]
fn smul(s: i8, o: u8) -> u8 {
    if s > 0 {
        o
    } else {
        (26 - o) % 26
    }
}

/// Signed weighted union-find over 52 nodes (G3 uses 0..26, G4 uses P=0..26, C=26..52).
/// value(x) = s[x]*value(par[x]) + o[x] (mod 26); roots carry an allowed-value mask.
struct Suf {
    par: [u8; 52],
    s: [i8; 52],
    o: [u8; 52],
    mask: [u32; 52],
}

impl Suf {
    fn new() -> Self {
        let mut par = [0u8; 52];
        for i in 0..52 {
            par[i] = i as u8;
        }
        Suf { par, s: [1; 52], o: [0; 52], mask: [FULL; 52] }
    }
    #[inline(always)]
    fn find(&mut self, x: usize) -> (usize, i8, u8) {
        let mut path = [0usize; 52];
        let mut n = 0;
        let mut r = x;
        while self.par[r] as usize != r {
            path[n] = r;
            n += 1;
            r = self.par[r] as usize;
        }
        if n >= 2 {
            for i in (0..n - 1).rev() {
                let y = path[i];
                let p = path[i + 1];
                let s2 = self.s[y] * self.s[p];
                let o2 = (smul(self.s[y], self.o[p]) + self.o[y]) % 26;
                self.par[y] = r as u8;
                self.s[y] = s2;
                self.o[y] = o2;
            }
        }
        if x == r {
            (r, 1, 0)
        } else {
            (r, self.s[x], self.o[x])
        }
    }
    /// Constraint value(x) + b*value(y) = w (b = -1 difference, +1 sum).
    #[inline(always)]
    fn add(&mut self, x: usize, y: usize, b: i8, w: u8) -> bool {
        let (rx, sx, ox) = self.find(x);
        let (ry, sy, oy) = self.find(y);
        let boy = smul(b, oy);
        if rx != ry {
            // ry = -b*sy*sx * rx + sy*(b*(w-ox) - oy)
            let snew = -b * sy * sx;
            let inner = (smul(b, (w + 26 - ox) % 26) + 26 - oy) % 26;
            let onew = smul(sy, inner);
            self.par[ry] = rx as u8;
            self.s[ry] = snew;
            self.o[ry] = onew;
            let my = self.mask[ry];
            if my != FULL {
                let mut t_mask = 0u32;
                for t in 0..26u8 {
                    let v = (smul(snew, t) + onew) % 26;
                    if my >> v & 1 == 1 {
                        t_mask |= 1 << t;
                    }
                }
                self.mask[rx] &= t_mask;
                if self.mask[rx] == 0 {
                    return false;
                }
            }
            true
        } else {
            let a = sx as i32 + b as i32 * sy as i32; // -2, 0, 2
            let rhs = (w as i32 - ox as i32 - boy as i32).rem_euclid(26);
            if a == 0 {
                rhs == 0
            } else {
                let mut t_mask = 0u32;
                for t in 0..26i32 {
                    if (a * t - rhs).rem_euclid(26) == 0 {
                        t_mask |= 1 << t;
                    }
                }
                self.mask[rx] &= t_mask;
                self.mask[rx] != 0
            }
        }
    }
}

/// Nodes needing distinct values: (node index, group). G3: one group; G4: P=0, C=1.
fn node_list(var: Var, inst: &Inst) -> Vec<(u8, u8)> {
    let mut seen = [false; 52];
    let mut v = Vec::new();
    for i in 0..NA {
        let (x, y) = match var {
            Var::G3 => (inst.c[i] as usize, inst.p[i] as usize),
            _ => (26 + inst.c[i] as usize, inst.p[i] as usize),
        };
        for n in [x, y] {
            if !seen[n] {
                seen[n] = true;
                let grp = if var == Var::G3 { 0 } else if n >= 26 { 1 } else { 0 };
                v.push((n as u8, grp));
            }
        }
    }
    v
}

fn is_sym(var: Var, s: Sg) -> bool {
    // Global shift symmetry: G3 Vig/Var (M -> M+t), G4 all signs
    // (Vig/Var: P,C -> P+t,C+t; Beau: P -> P-t, C -> C+t).
    !(var == Var::G3 && s == Sg::Beau)
}

fn edge(var: Var, s: Sg, inst: &Inst, i: usize, k: u8) -> (usize, usize, i8, u8) {
    let (x, y) = match var {
        Var::G3 => (inst.c[i] as usize, inst.p[i] as usize),
        _ => (26 + inst.c[i] as usize, inst.p[i] as usize),
    };
    match s {
        Sg::Vig => (x, y, -1, k),                  // X(c) - Y(p) = k
        Sg::VarB => (x, y, -1, (26 - k % 26) % 26), // X(c) - Y(p) = -k
        Sg::Beau => (x, y, 1, k),                  // X(c) + Y(p) = k
    }
}

#[derive(Clone, Copy, Default)]
struct Comp {
    size: u8,
    valid: u32,
    bp: [u32; 2], // per group: offsets of members with sign +1 (value = r + o)
    bm: [u32; 2], // per group: offsets of members with sign -1 (value = -r + o)
}

#[inline(always)]
fn rot(x: u32, r: u32) -> u32 {
    if r == 0 {
        x
    } else {
        ((x << r) | (x >> (26 - r))) & FULL
    }
}

#[inline(always)]
fn opt(c: &Comp, r: u32) -> [u32; 2] {
    let rr = (26 - r) % 26;
    [rot(c.bp[0], r) | rot(c.bm[0], rr), rot(c.bp[1], r) | rot(c.bm[1], rr)]
}

/// Exact completion search: choose a root value per component so that values
/// are distinct within each group. MRV ordering with forward checking.
fn dfs(comps: &[Comp], remaining: u64, used: [u32; 2], nodes: &mut u64) -> Option<bool> {
    if remaining == 0 {
        return Some(true);
    }
    *nodes += 1;
    if *nodes > BUDGET {
        return None;
    }
    let mut best = usize::MAX;
    let mut best_mask = 0u32;
    let mut best_cnt = u32::MAX;
    let mut rem = remaining;
    while rem != 0 {
        let j = rem.trailing_zeros() as usize;
        rem &= rem - 1;
        let c = &comps[j];
        let mut compat = 0u32;
        let mut v = c.valid;
        while v != 0 {
            let r = v.trailing_zeros();
            v &= v - 1;
            let o = opt(c, r);
            if o[0] & used[0] == 0 && o[1] & used[1] == 0 {
                compat |= 1 << r;
            }
        }
        let cnt = compat.count_ones();
        if cnt == 0 {
            return Some(false);
        }
        if cnt < best_cnt || (cnt == best_cnt && c.size > comps[best].size) {
            best = j;
            best_cnt = cnt;
            best_mask = compat;
        }
    }
    let c = &comps[best];
    let rest = remaining & !(1u64 << best);
    let mut v = best_mask;
    while v != 0 {
        let r = v.trailing_zeros();
        v &= v - 1;
        let o = opt(c, r);
        match dfs(comps, rest, [used[0] | o[0], used[1] | o[1]], nodes) {
            Some(true) => return Some(true),
            None => return None,
            _ => {}
        }
    }
    Some(false)
}

fn check_g34(var: Var, s: Sg, k: &[u8; NA], inst: &Inst, nodes: &[(u8, u8)], use_sym: bool) -> Res {
    let mut u = Suf::new();
    for i in 0..NA {
        let (x, y, b, w) = edge(var, s, inst, i, k[i]);
        if !u.add(x, y, b, w) {
            return Res::Fail;
        }
    }
    // completion
    let mut comp_of = [255u8; 52];
    let mut comps = [Comp::default(); 52];
    let mut nc = 0usize;
    for &(n, grp) in nodes {
        let (r, sn, on) = u.find(n as usize);
        if comp_of[r] == 255 {
            comp_of[r] = nc as u8;
            comps[nc].valid = u.mask[r];
            nc += 1;
        }
        let c = &mut comps[comp_of[r] as usize];
        c.size += 1;
        let bit = 1u32 << on;
        let g = grp as usize;
        let slot = if sn > 0 { &mut c.bp[g] } else { &mut c.bm[g] };
        if *slot & bit != 0 {
            return Res::NoCompletion; // same-sign collision: independent of r
        }
        *slot |= bit;
    }
    let mut largest = 0usize;
    for ci in 0..nc {
        let c = &mut comps[ci];
        let mut valid = 0u32;
        let mut vv = c.valid;
        let rr_mixed = c.bm[0] != 0 && c.bp[0] != 0 || c.bm[1] != 0 && c.bp[1] != 0;
        if !rr_mixed {
            valid = vv;
        } else {
            while vv != 0 {
                let r = vv.trailing_zeros();
                vv &= vv - 1;
                let rr = (26 - r) % 26;
                if rot(c.bp[0], r) & rot(c.bm[0], rr) == 0 && rot(c.bp[1], r) & rot(c.bm[1], rr) == 0 {
                    valid |= 1 << r;
                }
            }
        }
        c.valid = valid;
        if valid == 0 {
            return Res::NoCompletion;
        }
        if c.size > comps[largest].size {
            largest = ci;
        }
    }
    if use_sym && is_sym(var, s) {
        // fix the largest component's root to 0 (valid set is r-independent here)
        if comps[largest].valid & 1 == 1 {
            comps[largest].valid = 1;
        }
    }
    let mut nodes_used = 0u64;
    let all = (1u64 << nc) - 1;
    match dfs(&comps[..nc], all, [0, 0], &mut nodes_used) {
        Some(true) => Res::Fit,
        Some(false) => Res::NoCompletion,
        None => Res::Undecided,
    }
}

#[inline(always)]
fn check(var: Var, s: Sg, k: &[u8; NA], inst: &Inst, nodes: &[(u8, u8)], use_sym: bool) -> Res {
    match var {
        Var::G1 => {
            if check_g1(s, k, inst) {
                Res::Fit
            } else {
                Res::Fail
            }
        }
        Var::G2 => {
            if check_g2(s, k, inst) {
                Res::Fit
            } else {
                Res::Fail
            }
        }
        _ => check_g34(var, s, k, inst, nodes, use_sym),
    }
}

// ---------------------------------------------------------------- tallies

#[derive(Clone, Copy, Default, Debug)]
struct Tally {
    candidates: u64, // windows given the exact check
    uf_pass: u64,    // passed necessary (union-find / exact for G1,G2)
    fit: u64,
    undecided: u64,
    hash: u64, // order-independent hash of fitting windows
}

impl Tally {
    fn add(&mut self, o: &Tally) {
        self.candidates += o.candidates;
        self.uf_pass += o.uf_pass;
        self.fit += o.fit;
        self.undecided += o.undecided;
        self.hash = self.hash.wrapping_add(o.hash);
    }
    fn rec(&mut self, r: Res, x: &[u8; MAXL]) {
        self.candidates += 1;
        if r != Res::Fail {
            self.uf_pass += 1;
        }
        match r {
            Res::Fit => {
                self.fit += 1;
                self.hash = self.hash.wrapping_add(hash_x(x));
            }
            Res::Undecided => self.undecided += 1,
            _ => {}
        }
    }
}

fn hash_x(x: &[u8; MAXL]) -> u64 {
    let mut z = 0u64;
    for &b in x {
        z = z.wrapping_mul(31).wrapping_add(b as u64 + 1);
    }
    // splitmix64 finalizer
    z = z.wrapping_add(0x9E3779B97F4A7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}

// ---------------------------------------------------------------- brute force

fn brute(m: u32, l: usize, insts: &[Inst], cs: &[(Var, Sg)], use_sym: bool, threads: usize) -> Vec<Vec<Tally>> {
    let rows = stream_rows(m, l);
    let nodes: Vec<Vec<Vec<(u8, u8)>>> =
        insts.iter().map(|ins| cs.iter().map(|&(v, _)| node_list(v, ins)).collect()).collect();
    let next = AtomicUsize::new(0);
    let out = Mutex::new(vec![vec![Tally::default(); cs.len()]; insts.len()]);
    // columns
    let mut col = [[0u8; NA]; MAXL];
    for j in 0..l {
        for i in 0..NA {
            col[j][i] = rows[i][j] as u8;
        }
    }
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| {
                let mut local = vec![vec![Tally::default(); cs.len()]; insts.len()];
                loop {
                    let top = next.fetch_add(1, Ordering::Relaxed);
                    if top >= m as usize {
                        break;
                    }
                    let mut x = [0u8; MAXL];
                    x[l - 1] = top as u8;
                    let mut k = keys_from_x(&rows, &x, l, m);
                    let inner: u64 = (m as u64).pow((l - 1) as u32);
                    for _ in 0..inner {
                        for (ii, ins) in insts.iter().enumerate() {
                            for (ci, &(v, s)) in cs.iter().enumerate() {
                                let r = check(v, s, &k, ins, &nodes[ii][ci], use_sym);
                                local[ii][ci].rec(r, &x);
                            }
                        }
                        // odometer over digits 0..l-1
                        let mut d = 0;
                        while d < l - 1 {
                            x[d] += 1;
                            for i in 0..NA {
                                let t = k[i] + col[d][i];
                                k[i] = if t >= m as u8 { t - m as u8 } else { t };
                            }
                            if x[d] as u32 == m {
                                x[d] = 0;
                                d += 1;
                            } else {
                                break;
                            }
                        }
                    }
                }
                let mut o = out.lock().unwrap();
                for ii in 0..insts.len() {
                    for ci in 0..cs.len() {
                        o[ii][ci].add(&local[ii][ci]);
                    }
                }
            });
        }
    });
    out.into_inner().unwrap()
}

// ---------------------------------------------------------------- linear filter

#[derive(Clone, Debug)]
struct Form {
    c: [i32; NA],
    k0: i32,
}
impl Form {
    fn zero() -> Self {
        Form { c: [0; NA], k0: 0 }
    }
    fn unit(i: usize, sg: i32) -> Self {
        let mut f = Form::zero();
        f.c[i] = sg;
        f
    }
    fn scaled_add(&self, a: i32, o: &Form, b: i32) -> Form {
        let mut f = Form::zero();
        for i in 0..NA {
            f.c[i] = a * self.c[i] + b * o.c[i];
        }
        f.k0 = a * self.k0 + b * o.k0;
        f
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum EqKind {
    Full,   // form == 0 mod 26
    Parity, // form == 0 mod 2
}

/// Stream-independent necessary equations on the 24 anchor keys.
fn equations(var: Var, s: Sg, inst: &Inst) -> Vec<(Form, EqKind)> {
    let mut eqs = Vec::new();
    match var {
        Var::G1 | Var::G2 => {
            for i in 0..NA {
                for j in (i + 1)..NA {
                    let same = if var == Var::G1 { inst.c[i] == inst.c[j] } else { inst.p[i] == inst.p[j] };
                    if !same {
                        continue;
                    }
                    // first later occurrence only (spanning chain)
                    let pi = inst.p[i] as i32;
                    let pj = inst.p[j] as i32;
                    let ci = inst.c[i] as i32;
                    let cj = inst.c[j] as i32;
                    let d = match (var, s) {
                        (Var::G1, Sg::Vig) => pj - pi,
                        (Var::G1, _) => pi - pj,
                        (Var::G2, Sg::VarB) => cj - ci,
                        (Var::G2, _) => ci - cj,
                        _ => unreachable!(),
                    };
                    let mut f = Form::zero();
                    f.c[i] = 1;
                    f.c[j] = -1;
                    f.k0 = -d;
                    eqs.push((f, EqKind::Full));
                    break;
                }
            }
        }
        Var::G3 | Var::G4 => {
            // symbolic signed union-find, no path compression
            let mut par = [0usize; 52];
            for i in 0..52 {
                par[i] = i;
            }
            let mut sgn = [1i32; 52];
            let mut off: Vec<Form> = (0..52).map(|_| Form::zero()).collect();
            fn find(par: &[usize; 52], sgn: &[i32; 52], off: &[Form], x: usize) -> (usize, i32, Form) {
                if par[x] == x {
                    return (x, 1, Form::zero());
                }
                let (r, sp, op) = find(par, sgn, off, par[x]);
                // value(x) = sgn[x]*value(par) + off[x] = sgn[x]*(sp r + op) + off[x]
                (r, sgn[x] * sp, op.scaled_add(sgn[x], &off[x], 1))
            }
            for i in 0..NA {
                let (x, y) = match var {
                    Var::G3 => (inst.c[i] as usize, inst.p[i] as usize),
                    _ => (26 + inst.c[i] as usize, inst.p[i] as usize),
                };
                let (b, w) = match s {
                    Sg::Vig => (-1, Form::unit(i, 1)),
                    Sg::VarB => (-1, Form::unit(i, -1)),
                    Sg::Beau => (1, Form::unit(i, 1)),
                };
                let (rx, sx, ox) = find(&par, &sgn, &off, x);
                let (ry, sy, oy) = find(&par, &sgn, &off, y);
                if rx != ry {
                    par[ry] = rx;
                    sgn[ry] = -b * sy * sx;
                    // sy*(b*(w - ox) - oy)
                    let wmox = w.scaled_add(1, &ox, -1);
                    let inner = wmox.scaled_add(b, &oy, -1);
                    off[ry] = inner.scaled_add(sy, &Form::zero(), 0);
                } else {
                    let a = sx + b * sy;
                    // ox + b*oy - w  == 0 (a==0)  or  even (a==+-2)
                    let f = ox.scaled_add(1, &oy, b).scaled_add(1, &w, -1);
                    eqs.push((f, if a == 0 { EqKind::Full } else { EqKind::Parity }));
                }
            }
        }
    }
    eqs
}

fn inv_mod(a: u32, p: u32) -> u32 {
    for t in 1..p {
        if a * t % p == 1 {
            return t;
        }
    }
    panic!("no inverse")
}

/// All solutions x in GF(p)^l of rows (coef, rhs). None if inconsistent.
fn solve_mod_p(rows: &[([u32; MAXL], u32)], l: usize, p: u32) -> Option<Vec<[u8; MAXL]>> {
    let mut a: Vec<[u32; MAXL + 1]> = rows
        .iter()
        .map(|(c, r)| {
            let mut v = [0u32; MAXL + 1];
            for j in 0..l {
                v[j] = c[j] % p;
            }
            v[MAXL] = r % p;
            v
        })
        .collect();
    let mut pivots: Vec<usize> = Vec::new();
    let mut row = 0;
    for col in 0..l {
        let Some(pr) = (row..a.len()).find(|&r| a[r][col] != 0) else { continue };
        a.swap(row, pr);
        let iv = inv_mod(a[row][col], p);
        for j in 0..=MAXL {
            a[row][j] = a[row][j] * iv % p;
        }
        for r in 0..a.len() {
            if r != row && a[r][col] != 0 {
                let f = a[r][col];
                for j in 0..=MAXL {
                    a[r][j] = (a[r][j] + p * p - f * a[row][j]) % p;
                }
            }
        }
        pivots.push(col);
        row += 1;
        if row == a.len() {
            break;
        }
    }
    for r in row..a.len() {
        if a[r][MAXL] != 0 {
            return None;
        }
    }
    let free: Vec<usize> = (0..l).filter(|c| !pivots.contains(c)).collect();
    let nsol = (p as u64).pow(free.len() as u32);
    let mut out = Vec::with_capacity(nsol as usize);
    let mut fv = vec![0u32; free.len()];
    for _ in 0..nsol {
        let mut x = [0u8; MAXL];
        for (t, &c) in free.iter().enumerate() {
            x[c] = fv[t] as u8;
        }
        for (ri, &pc) in pivots.iter().enumerate() {
            let mut v = a[ri][MAXL];
            for &c in &free {
                v = (v + p * p - a[ri][c] * x[c] as u32) % p;
            }
            x[pc] = v as u8;
        }
        out.push(x);
        for t in 0..free.len() {
            fv[t] += 1;
            if fv[t] == p {
                fv[t] = 0;
            } else {
                break;
            }
        }
    }
    Some(out)
}

struct LinInfo {
    n_full: usize,
    n_parity: usize,
    n_dropped_to_parity: usize, // m=10 full equations with several integer candidates
    infeasible: bool,
    candidates: u64,
}

/// Necessary-condition candidate windows for one (cell, m, l, inst), as the
/// two prime-field solution lists (product = candidates, combined by CRT).
fn lin_solutions(var: Var, s: Sg, inst: &Inst, m: u32, l: usize, rows: &[[u32; MAXL]; NA]) -> (Option<(Vec<[u8; MAXL]>, Vec<[u8; MAXL]>)>, LinInfo) {
    let eqs = equations(var, s, inst);
    let (p1, p2) = if m == 26 { (2u32, 13u32) } else { (2u32, 5u32) };
    let mut r1: Vec<([u32; MAXL], u32)> = Vec::new();
    let mut r2: Vec<([u32; MAXL], u32)> = Vec::new();
    let mut info = LinInfo { n_full: 0, n_parity: 0, n_dropped_to_parity: 0, infeasible: false, candidates: 0 };
    let proj = |f: &Form, p: u32| -> [u32; MAXL] {
        let mut v = [0u32; MAXL];
        for j in 0..l {
            let mut acc: i64 = 0;
            for i in 0..NA {
                acc += f.c[i] as i64 * rows[i][j] as i64;
            }
            v[j] = acc.rem_euclid(p as i64) as u32;
        }
        v
    };
    for (f, kind) in &eqs {
        match kind {
            EqKind::Full => info.n_full += 1,
            EqKind::Parity => info.n_parity += 1,
        }
        // sum c_i k_i == -k0 (mod 26) [Full] or (mod 2) [Parity]
        let target = (-(f.k0 as i64)).rem_euclid(26);
        if m == 26 {
            r1.push((proj(f, p1), (target % p1 as i64) as u32));
            if *kind == EqKind::Full {
                r2.push((proj(f, p2), (target % p2 as i64) as u32));
            }
        } else {
            // integer sum T = sum c_i k_i, k_i in 0..=9
            let lo: i64 = f.c.iter().filter(|&&c| c < 0).map(|&c| 9 * c as i64).sum();
            let hi: i64 = f.c.iter().filter(|&&c| c > 0).map(|&c| 9 * c as i64).sum();
            let tpar = (target % 2) as u32; // 26 even: parity of T is fixed either way
            if *kind == EqKind::Parity {
                r1.push((proj(f, 2), tpar));
                continue;
            }
            let cands: Vec<i64> = (lo..=hi).filter(|t| (t - target).rem_euclid(26) == 0).collect();
            if cands.is_empty() {
                info.infeasible = true;
            } else if cands.len() == 1 {
                let t = cands[0];
                r1.push((proj(f, 2), t.rem_euclid(2) as u32));
                r2.push((proj(f, 5), t.rem_euclid(5) as u32));
            } else {
                info.n_dropped_to_parity += 1;
                r1.push((proj(f, 2), tpar));
            }
        }
    }
    if info.infeasible {
        return (None, info);
    }
    let (Some(s1), Some(s2)) = (solve_mod_p(&r1, l, p1), solve_mod_p(&r2, l, p2)) else {
        return (None, info);
    };
    info.candidates = s1.len() as u64 * s2.len() as u64;
    (Some((s1, s2)), info)
}

fn crt_table(m: u32) -> [[u8; 13]; 2] {
    let p2 = if m == 26 { 13 } else { 5 };
    let mut crt = [[0u8; 13]; 2];
    for xv in 0..m {
        crt[(xv % 2) as usize][(xv % p2) as usize] = xv as u8;
    }
    crt
}

/// Exact count over the linear candidates; `nthreads` > 1 splits the second list.
fn linear_cell(var: Var, s: Sg, inst: &Inst, m: u32, l: usize, rows: &[[u32; MAXL]; NA], use_sym: bool, examples: &mut Vec<[u8; MAXL]>, max_ex: usize, nthreads: usize, planted: Option<&[u8; MAXL]>) -> (Tally, LinInfo, bool) {
    let (sol, info) = lin_solutions(var, s, inst, m, l, rows);
    let Some((s1, s2)) = sol else { return (Tally::default(), info, false) };
    let nodes = node_list(var, inst);
    let crt = crt_table(m);
    let nt = nthreads.max(1).min(s2.len().max(1));
    let chunk = s2.len().div_ceil(nt);
    let results: Vec<(Tally, Vec<[u8; MAXL]>, bool)> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..nt)
            .map(|t| {
                let s1 = &s1;
                let s2 = &s2;
                let nodes = &nodes;
                sc.spawn(move || {
                    let mut tl = Tally::default();
                    let mut ex = Vec::new();
                    let mut seen_planted = false;
                    let lo = (t * chunk).min(s2.len());
                    let hi = ((t + 1) * chunk).min(s2.len());
                    for b in &s2[lo..hi] {
                        for a in s1 {
                            let mut x = [0u8; MAXL];
                            for j in 0..l {
                                x[j] = crt[a[j] as usize][b[j] as usize];
                            }
                            if let Some(pw) = planted {
                                if x[..l] == pw[..l] {
                                    seen_planted = true;
                                }
                            }
                            let k = keys_from_x(rows, &x, l, m);
                            let r = check(var, s, &k, inst, nodes, use_sym);
                            tl.rec(r, &x);
                            if r == Res::Fit && ex.len() < max_ex {
                                ex.push(x);
                            }
                        }
                    }
                    (tl, ex, seen_planted)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut t = Tally::default();
    let mut seen = false;
    for (tl, ex, sp) in results {
        t.add(&tl);
        seen |= sp;
        for x in ex {
            if examples.len() < max_ex {
                examples.push(x);
            }
        }
    }
    (t, info, seen)
}

/// Uniform sample (with replacement) of the linear candidate set, for null
/// cells too large to enumerate. Returns (sampled tally, info, candidates).
fn sampled_cell(var: Var, s: Sg, inst: &Inst, m: u32, l: usize, rows: &[[u32; MAXL]; NA], use_sym: bool, nsample: u64, rng_seed: u64) -> (Tally, LinInfo) {
    let (sol, info) = lin_solutions(var, s, inst, m, l, rows);
    let Some((s1, s2)) = sol else { return (Tally::default(), info) };
    let nodes = node_list(var, inst);
    let crt = crt_table(m);
    let mut rng = ChaCha8Rng::seed_from_u64(rng_seed);
    let mut t = Tally::default();
    for _ in 0..nsample {
        let a = &s1[rng.random_range(0..s1.len())];
        let b = &s2[rng.random_range(0..s2.len())];
        let mut x = [0u8; MAXL];
        for j in 0..l {
            x[j] = crt[a[j] as usize][b[j] as usize];
        }
        let k = keys_from_x(rows, &x, l, m);
        let r = check(var, s, &k, inst, &nodes, use_sym);
        t.rec(r, &x);
    }
    (t, info)
}

/// Candidate count only (cheap).
fn candidate_count(var: Var, s: Sg, inst: &Inst, m: u32, l: usize, rows: &[[u32; MAXL]; NA]) -> u64 {
    lin_solutions(var, s, inst, m, l, rows).1.candidates
}

// ---------------------------------------------------------------- ciphertexts

fn shuffled(seed: u64) -> Vec<u8> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut v = CT_K4.to_vec();
    v.shuffle(&mut rng);
    v
}

// ---------------------------------------------------------------- planted control

fn rand_perm(rng: &mut ChaCha8Rng) -> [u8; 26] {
    let mut v: Vec<u8> = (0..26).collect();
    v.shuffle(rng);
    let mut a = [0u8; 26];
    a.copy_from_slice(&v);
    a
}

/// Encrypt a planted plaintext; returns ciphertext and the true window.
fn plant(var: Var, s: Sg, m: u32, l: usize, rng: &mut ChaCha8Rng) -> (Vec<u8>, [u8; MAXL], Vec<u8>) {
    let a = anchors();
    let mut pt: Vec<u8> = (0..97).map(|_| rng.random_range(0..26u8)).collect();
    for &(pos, ch) in &a {
        pt[pos] = ch;
    }
    // stream from random primer at 0..l
    let mut k = vec![0u8; 97];
    for i in 0..l {
        k[i] = rng.random_range(0..m) as u8;
    }
    for i in l..97 {
        k[i] = ((k[i - l] as u32 + k[i - l + 1] as u32) % m) as u8;
    }
    let mut w = [0u8; MAXL];
    for j in 0..l {
        w[j] = k[21 + j];
    }
    // alphabets: value = alpha[letter]; inverse: letter = inv[value]
    let pa = rand_perm(rng);
    let ca = rand_perm(rng);
    let mut cinv = [0u8; 26];
    for (letter, &val) in ca.iter().enumerate() {
        cinv[val as usize] = letter as u8;
    }
    let mut pinv_same = [0u8; 26]; // for G3 (M = pa)
    for (letter, &val) in pa.iter().enumerate() {
        pinv_same[val as usize] = letter as u8;
    }
    let ct: Vec<u8> = (0..97)
        .map(|i| {
            let p = pt[i];
            let ki = k[i];
            let c = match var {
                Var::G1 => cinv[g(s, p, ki) as usize],     // M(c) = g(S(p),k)
                Var::G2 => g(s, pa[p as usize], ki),         // S(c) = g(P(p),k)
                Var::G3 => pinv_same[g(s, pa[p as usize], ki) as usize], // M(c) = g(M(p),k)
                Var::G4 => cinv[g(s, pa[p as usize], ki) as usize],      // C(c) = g(P(p),k)
            };
            c + b'A'
        })
        .collect();
    (ct, w, k)
}

// ---------------------------------------------------------------- json helpers

fn jstr(s: &str) -> String {
    format!("\"{}\"", s)
}
fn win_str(x: &[u8; MAXL], l: usize) -> String {
    let v: Vec<String> = x[..l].iter().map(|d| d.to_string()).collect();
    format!("[{}]", v.join(","))
}

fn threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
}

// ---------------------------------------------------------------- modes

fn mode_control(out: &str) {
    let start = Instant::now();
    let mut lines = Vec::new();
    let mut all_ok = true;
    let mut idx = 0u64;
    for &(m, l) in &mls() {
        for &(v, s) in &cells() {
            idx += 1;
            let mut rng = ChaCha8Rng::seed_from_u64(1_000_000 + idx);
            let (ct, w, kfull) = plant(v, s, m, l, &mut rng);
            // independent stream check: window regenerates the stream
            let regen = stream_from_window(m, l, &w[..l]);
            let stream_ok = regen == kfull;
            let inst = inst_from(&ct);
            let rows = stream_rows(m, l);
            let kk = keys_from_x(&rows, &w, l, m);
            let direct = check(v, s, &kk, &inst, &node_list(v, &inst), true);
            let mut ex = Vec::new();
            let (t, info, in_cands) = linear_cell(v, s, &inst, m, l, &rows, true, &mut ex, 0, threads(), Some(&w));
            let total = (m as u64).pow(l as u32);
            // brute cross-check on small spaces
            let brute_t = if total <= 1_000_000 {
                let bt = brute(m, l, &[inst], &[(v, s)], true, threads());
                Some(bt[0][0])
            } else {
                None
            };
            let brute_ok = brute_t.map(|b| b.fit == t.fit && b.hash == t.hash && b.uf_pass >= t.uf_pass).unwrap_or(true);
            let ok = stream_ok && direct == Res::Fit && in_cands && brute_ok && t.fit >= 1;
            all_ok &= ok;
            lines.push(format!(
                "{{\"variant\":{},\"sign\":{},\"m\":{},\"L\":{},\"true_window\":{},\"stream_regen_ok\":{},\"planted_accepted\":{},\"planted_in_linear_candidates\":{},\"streams_total\":{},\"linear_candidates\":{},\"fit\":{},\"undecided\":{},\"fit_fraction\":{:.3e},\"brute_fit\":{},\"brute_matches_linear\":{},\"eq_full\":{},\"eq_parity\":{},\"ok\":{}}}",
                jstr(vname(v)), jstr(sname(s)), m, l, win_str(&w, l), stream_ok, direct == Res::Fit, in_cands, total, info.candidates, t.fit, t.undecided,
                t.fit as f64 / total as f64,
                brute_t.map(|b| b.fit.to_string()).unwrap_or("null".into()), brute_ok, info.n_full, info.n_parity, ok
            ));
        }
    }
    let json = format!("{{\"all_ok\":{},\"seconds\":{:.1},\"controls\":[\n{}\n]}}\n", all_ok, start.elapsed().as_secs_f64(), lines.join(",\n"));
    std::fs::write(out, json).unwrap();
    println!("control all_ok={all_ok} in {:.1}s", start.elapsed().as_secs_f64());
}

fn mode_brute(out: &str, use_sym: bool, null_seeds: &[u64], max_total: u64) {
    let start = Instant::now();
    let mut insts = vec![inst_from(CT_K4)];
    for &sd in null_seeds {
        insts.push(inst_from(&shuffled(sd)));
    }
    let cs = cells();
    let mut lines = Vec::new();
    for &(m, l) in &mls() {
        let total = (m as u64).pow(l as u32);
        if total > max_total {
            continue;
        }
        let t0 = Instant::now();
        let res = brute(m, l, &insts, &cs, use_sym, threads());
        for (ii, r) in res.iter().enumerate() {
            let seed = if ii == 0 { 0 } else { null_seeds[ii - 1] };
            for (ci, &(v, s)) in cs.iter().enumerate() {
                let t = r[ci];
                lines.push(format!(
                    "{{\"seed\":{},\"variant\":{},\"sign\":{},\"m\":{},\"L\":{},\"streams\":{},\"uf_pass\":{},\"fit\":{},\"undecided\":{},\"hash\":\"{:016x}\"}}",
                    seed, jstr(vname(v)), jstr(sname(s)), m, l, t.candidates, t.uf_pass, t.fit, t.undecided, t.hash
                ));
            }
        }
        eprintln!("brute m={m} L={l} done in {:.1}s", t0.elapsed().as_secs_f64());
    }
    let json = format!("{{\"use_sym\":{},\"seconds\":{:.1},\"rows\":[\n{}\n]}}\n", use_sym, start.elapsed().as_secs_f64(), lines.join(",\n"));
    std::fs::write(out, json).unwrap();
    println!("brute done in {:.1}s", start.elapsed().as_secs_f64());
}

fn mode_linear(out: &str, use_sym: bool, nseeds: u64, cap: u64, nsample: u64, nthreads: usize) {
    let start = Instant::now();
    let mut seeds = vec![0u64];
    seeds.extend(1..=nseeds);
    let cs = cells();
    let next = AtomicUsize::new(0);
    let lines = Mutex::new(Vec::<(u64, usize, String)>::new());
    std::thread::scope(|sc| {
        for _ in 0..nthreads {
            sc.spawn(|| loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                if idx >= seeds.len() {
                    break;
                }
                let seed = seeds[idx];
                let ct = if seed == 0 { CT_K4.to_vec() } else { shuffled(seed) };
                let inst = inst_from(&ct);
                let mut mine = Vec::new();
                let mut order = 0usize;
                for &(m, l) in &mls() {
                    let rows = stream_rows(m, l);
                    for &(v, s) in &cs {
                        let mut ex = Vec::new();
                        let max_ex = if seed == 0 { 25 } else { 0 };
                        let ncand = candidate_count(v, s, &inst, m, l, &rows);
                        let exact = seed == 0 || ncand <= cap;
                        let (t, info) = if exact {
                            let (t, info, _) = linear_cell(v, s, &inst, m, l, &rows, use_sym, &mut ex, max_ex, 1, None);
                            (t, info)
                        } else {
                            sampled_cell(v, s, &inst, m, l, &rows, use_sym, nsample, seed * 1_000_003 + order as u64 * 7919 + 17)
                        };
                        let (fit_est, fit_se, uf_est) = if exact {
                            (t.fit as f64, 0.0, t.uf_pass as f64)
                        } else {
                            let pr = t.fit as f64 / nsample as f64;
                            let c = info.candidates as f64;
                            (pr * c, c * (pr * (1.0 - pr) / nsample as f64).sqrt(), t.uf_pass as f64 / nsample as f64 * c)
                        };
                        let exs: Vec<String> = ex.iter().map(|x| win_str(x, l)).collect();
                        mine.push((seed, order, format!(
                            "{{\"seed\":{},\"variant\":{},\"sign\":{},\"m\":{},\"L\":{},\"streams_total\":{},\"eq_full\":{},\"eq_parity\":{},\"eq_full_weakened_to_parity\":{},\"structurally_infeasible\":{},\"candidates\":{},\"exact\":{},\"checked\":{},\"uf_pass\":{},\"fit\":{},\"undecided\":{},\"fit_estimate\":{:.1},\"fit_se\":{:.1},\"uf_pass_estimate\":{:.1},\"hash\":\"{:016x}\",\"example_windows\":[{}]}}",
                            seed, jstr(vname(v)), jstr(sname(s)), m, l, (m as u64).pow(l as u32), info.n_full, info.n_parity, info.n_dropped_to_parity, info.infeasible,
                            info.candidates, exact, t.candidates, t.uf_pass, t.fit, t.undecided, fit_est, fit_se, uf_est, t.hash, exs.join(",")
                        )));
                        order += 1;
                    }
                }
                if seed % 20 == 0 {
                    eprintln!("seed {seed} done at {:.1}s", start.elapsed().as_secs_f64());
                }
                lines.lock().unwrap().extend(mine);
            });
        }
    });
    let mut l = lines.into_inner().unwrap();
    l.sort_by_key(|(s, o, _)| (*s, *o));
    let body: Vec<String> = l.into_iter().map(|(_, _, s)| s).collect();
    let json = format!("{{\"use_sym\":{},\"nseeds\":{},\"cap\":{},\"nsample\":{},\"seconds\":{:.1},\"rows\":[\n{}\n]}}\n", use_sym, nseeds, cap, nsample, start.elapsed().as_secs_f64(), body.join(",\n"));
    std::fs::write(out, json).unwrap();
    println!("linear done in {:.1}s", start.elapsed().as_secs_f64());
}

/// Print the K4 anchor graph / equations for the record.
fn mode_describe() {
    let inst = inst_from(CT_K4);
    let ctl: String = inst.c.iter().map(|&c| (c + b'A') as char).collect();
    println!("anchor ciphertext letters: {ctl}");
    for &(v, s) in &cells() {
        let eqs = equations(v, s, &inst);
        let nf = eqs.iter().filter(|e| e.1 == EqKind::Full).count();
        let np = eqs.len() - nf;
        println!("{} {}: {} full, {} parity equations; nodes {}", vname(v), sname(s), nf, np, node_list(v, &inst).len());
        if v == Var::G3 || v == Var::G4 {
            for (f, kd) in &eqs {
                let terms: Vec<String> = (0..NA).filter(|&i| f.c[i] != 0).map(|i| format!("{:+}*k{}", f.c[i], anchors()[i].0)).collect();
                println!("   {:?}: {} {:+} == 0", kd, terms.join(" "), f.k0);
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let nosym = args.iter().any(|a| a == "--nosym");
    match mode {
        "describe" => mode_describe(),
        "control" => mode_control(&args[2]),
        "brute" => {
            // brute OUT MAXTOTAL [seed,seed,...]
            let max_total: u64 = args[3].parse().unwrap();
            let seeds: Vec<u64> = args.get(4).filter(|s| !s.starts_with("--")).map(|s| s.split(',').map(|x| x.parse().unwrap()).collect()).unwrap_or_default();
            mode_brute(&args[2], !nosym, &seeds, max_total)
        }
        "linear" => {
            // linear OUT NSEEDS CAP NSAMPLE THREADS
            let n: u64 = args[3].parse().unwrap();
            let cap: u64 = args[4].parse().unwrap();
            let ns: u64 = args[5].parse().unwrap();
            let th: usize = args[6].parse().unwrap();
            mode_linear(&args[2], !nosym, n, cap, ns, th)
        }
        "timecells" => {
            let seed: u64 = args[2].parse().unwrap();
            let ct = if seed == 0 { CT_K4.to_vec() } else { shuffled(seed) };
            let inst = inst_from(&ct);
            for &(m, l) in &mls() {
                let rows = stream_rows(m, l);
                for &(v, s) in &cells() {
                    let t0 = Instant::now();
                    let mut ex = Vec::new();
                    let (t, info, _) = linear_cell(v, s, &inst, m, l, &rows, true, &mut ex, 0, 1, None);
                    eprintln!("{} {} m={m} L={l} cand={} uf={} fit={} {:.2}s", vname(v), sname(s), info.candidates, t.uf_pass, t.fit, t0.elapsed().as_secs_f64());
                }
            }
        }
        _ => eprintln!("usage: describe | control OUT | brute OUT MAXTOTAL [seeds] [--nosym] | linear OUT NSEEDS [--nosym]"),
    }
}
