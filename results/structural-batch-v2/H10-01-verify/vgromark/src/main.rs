// Independent verifier for H10-01 (Gromark with arbitrary mixed alphabets).
// Written from the preregistration text only.
//
// Conventions (src/eliminate.rs): Vigenere c = p + k, Beaufort c = k - p,
// variant Beaufort c = p - k (mod 26), on alphabet indices.
//   G1: M^{-1}(c) = f(S(p), k)          (M free, cipher side)
//   G2: S(c)      = f(P(p), k)          (P free, plain side)
//   G3: M(c)      = f(M(p), k)          (one free alphabet both sides)
//   G4: C(c)      = f(P(p), k)          (two free alphabets)
// with f_vig(x,k)=x+k, f_beau(x,k)=k-x, f_var(x,k)=x-k.
// Key: k[i] = k[i-L] + k[i-L+1] (mod m), enumerated by the L values at
// zero-based positions 21..21+L-1. For m=10 the digit is added mod 26.

use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const CT: &str = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
const W1: &str = "EASTNORTHEAST";
const W2: &str = "BERLINCLOCK";
const S1: usize = 21;
const S2: usize = 63;
const SPAN: usize = 53; // positions 21..=73

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sg {
    Vig,
    Beau,
    Var,
}
const SIGNS: [Sg; 3] = [Sg::Vig, Sg::Beau, Sg::Var];
fn sname(s: Sg) -> &'static str {
    match s {
        Sg::Vig => "vigenere",
        Sg::Beau => "beaufort",
        Sg::Var => "variant",
    }
}
fn f(s: Sg, x: u8, k: u8) -> u8 {
    match s {
        Sg::Vig => (x + k) % 26,
        Sg::Beau => (k + 26 - x) % 26,
        Sg::Var => (x + 26 - k) % 26,
    }
}

#[derive(Clone, Copy)]
struct Anc {
    t: usize,
    p: u8,
    c: u8,
}

fn letters(s: &str) -> Vec<u8> {
    s.bytes().map(|b| b - b'A').collect()
}

fn anchors_of(ct: &[u8]) -> Vec<Anc> {
    let mut v = Vec::new();
    for (i, p) in letters(W1).into_iter().enumerate() {
        v.push(Anc { t: S1 + i - S1, p, c: ct[S1 + i] });
    }
    for (i, p) in letters(W2).into_iter().enumerate() {
        v.push(Anc { t: S2 + i - S1, p, c: ct[S2 + i] });
    }
    v
}

/// coef[t][l]: k[21+t] = sum_l coef[t][l] * w_l (mod m)
fn coef_matrix(m: u32, l: usize) -> Vec<Vec<u32>> {
    let mut c = vec![vec![0u32; l]; SPAN];
    for t in 0..l.min(SPAN) {
        c[t][t] = 1;
    }
    for t in l..SPAN {
        for j in 0..l {
            c[t][j] = (c[t - l][j] + c[t - l + 1][j]) % m;
        }
    }
    c
}

/// direct stream generation (used for cross-checks)
fn stream_from_window(w: &[u32], m: u32) -> Vec<u32> {
    let l = w.len();
    let mut k = w.to_vec();
    while k.len() < SPAN {
        let t = k.len();
        k.push((k[t - l] + k[t - l + 1]) % m);
    }
    k
}

// ---------------- unary checks (G1, G2) ----------------
fn g1(anc: &[Anc], keys: &[u8], s: Sg) -> bool {
    let mut v2c = [255u8; 26];
    let mut c2v = [255u8; 26];
    for (j, a) in anc.iter().enumerate() {
        let v = f(s, a.p, keys[j]) as usize;
        let c = a.c as usize;
        if v2c[v] == 255 && c2v[c] == 255 {
            v2c[v] = c as u8;
            c2v[c] = v as u8;
        } else if v2c[v] as usize != c || c2v[c] as usize != v {
            return false;
        }
    }
    true
}
fn g2(anc: &[Anc], keys: &[u8], s: Sg) -> bool {
    // S(c) = f(P(p), k)  =>  P(p) = finv
    let mut p2u = [255u8; 26];
    let mut u2p = [255u8; 26];
    for (j, a) in anc.iter().enumerate() {
        let k = keys[j];
        let u = match s {
            Sg::Vig => (a.c + 26 - k) % 26,
            Sg::Beau => (k + 26 - a.c) % 26,
            Sg::Var => (a.c + k) % 26,
        } as usize;
        let p = a.p as usize;
        if p2u[p] == 255 && u2p[u] == 255 {
            p2u[p] = u as u8;
            u2p[u] = p as u8;
        } else if p2u[p] as usize != u || u2p[u] as usize != p {
            return false;
        }
    }
    true
}

// ---------------- binary systems (G3, G4) ----------------
// constraint for anchor j: a*x_u + b*x_v = k_j (mod 26), a,b in {+1,-1}
#[derive(Clone)]
struct Bin {
    nvar: usize,
    group: Vec<u8>, // per var: 0 or 1 (injectivity group)
    eu: Vec<usize>,
    ev: Vec<usize>,
    ea: Vec<i32>,
    eb: Vec<i32>,
    comps: Vec<Vec<usize>>, // vars per component (root first)
    comp_of: Vec<usize>,
    // tree order: (child, parent, edge, a_par, b_child)
    tree: Vec<(usize, usize, usize, i32, i32)>,
    sgn: Vec<i32>, // stream-independent sign of root in var value
    nontree: Vec<usize>,
    nt_coef: Vec<i32>,
}

fn build_bin(anc: &[Anc], g4: bool, s: Sg) -> Bin {
    let nvar = if g4 { 52 } else { 26 };
    let mut group = vec![0u8; nvar];
    if g4 {
        for v in 26..52 {
            group[v] = 1;
        }
    }
    let (a, b) = match s {
        Sg::Vig => (-1, 1),
        Sg::Beau => (1, 1),
        Sg::Var => (1, -1),
    };
    let mut eu = vec![];
    let mut ev = vec![];
    let mut ea = vec![];
    let mut eb = vec![];
    for x in anc {
        eu.push(x.p as usize);
        ev.push(if g4 { 26 + x.c as usize } else { x.c as usize });
        ea.push(a);
        eb.push(b);
    }
    let ne = eu.len();
    let mut adj: Vec<Vec<usize>> = vec![vec![]; nvar];
    let mut used = vec![false; nvar];
    for j in 0..ne {
        adj[eu[j]].push(j);
        if ev[j] != eu[j] {
            adj[ev[j]].push(j);
        }
        used[eu[j]] = true;
        used[ev[j]] = true;
    }
    let mut comp_of = vec![usize::MAX; nvar];
    let mut comps = vec![];
    let mut tree = vec![];
    let mut sgn = vec![0i32; nvar];
    let mut is_tree = vec![false; ne];
    for r in 0..nvar {
        if !used[r] || comp_of[r] != usize::MAX {
            continue;
        }
        let ci = comps.len();
        let mut comp = vec![r];
        comp_of[r] = ci;
        sgn[r] = 1;
        let mut q = std::collections::VecDeque::new();
        q.push_back(r);
        while let Some(x) = q.pop_front() {
            for &j in &adj[x] {
                let (y, apar, bch) = if eu[j] == x {
                    (ev[j], ea[j], eb[j])
                } else {
                    (eu[j], eb[j], ea[j])
                };
                if comp_of[y] == usize::MAX {
                    comp_of[y] = ci;
                    // x_y = bch*(k - apar*x_x) ; sgn_y = -bch*apar*sgn_x
                    sgn[y] = -bch * apar * sgn[x];
                    tree.push((y, x, j, apar, bch));
                    is_tree[j] = true;
                    comp.push(y);
                    q.push_back(y);
                }
            }
        }
        comps.push(comp);
    }
    let nontree: Vec<usize> = (0..ne).filter(|&j| !is_tree[j]).collect();
    let nt_coef = nontree
        .iter()
        .map(|&j| ea[j] * sgn[eu[j]] + eb[j] * sgn[ev[j]])
        .collect();
    Bin { nvar, group, eu, ev, ea, eb, comps, comp_of, tree, sgn, nontree, nt_coef }
}

#[derive(Default, Clone, Copy)]
struct BinOut {
    cyc: bool,  // cycle constraints satisfiable for some root in every component
    coll: bool, // and each component has a root with no internal collision
    fit: bool,  // and a disjoint placement exists
    undecided: bool,
}

fn mm(x: i32) -> u8 {
    x.rem_euclid(26) as u8
}

fn bin_check(bs: &Bin, keys: &[u8], dfs_budget: u64) -> BinOut {
    let mut out = BinOut::default();
    let mut o = [0i32; 52];
    for &(y, x, j, apar, bch) in &bs.tree {
        o[y] = (bch * (keys[j] as i32 - apar * o[x])).rem_euclid(26);
    }
    let nc = bs.comps.len();
    let mut rmask = vec![(1u32 << 26) - 1; nc];
    for (i, &j) in bs.nontree.iter().enumerate() {
        let res = (keys[j] as i32 - bs.ea[j] * o[bs.eu[j]] - bs.eb[j] * o[bs.ev[j]]).rem_euclid(26);
        let co = bs.nt_coef[i];
        let ci = bs.comp_of[bs.eu[j]];
        if co == 0 {
            if res != 0 {
                return out;
            }
        } else {
            let mut msk = 0u32;
            for r in 0..26 {
                if (co * r - res).rem_euclid(26) == 0 {
                    msk |= 1 << r;
                }
            }
            rmask[ci] &= msk;
            if rmask[ci] == 0 {
                return out;
            }
        }
    }
    out.cyc = true;
    // options per component
    let mut opts: Vec<Vec<u64>> = Vec::with_capacity(nc);
    for ci in 0..nc {
        let mut v = vec![];
        for r in 0..26i32 {
            if rmask[ci] >> r & 1 == 0 {
                continue;
            }
            let mut msk = 0u64;
            let mut ok = true;
            for &x in &bs.comps[ci] {
                let val = mm(bs.sgn[x] * r + o[x]) as u64;
                let bit = 1u64 << (val + 32 * bs.group[x] as u64);
                if msk & bit != 0 {
                    ok = false;
                    break;
                }
                msk |= bit;
            }
            if ok {
                v.push(msk);
            }
        }
        if v.is_empty() {
            return out;
        }
        v.sort();
        v.dedup();
        opts.push(v);
    }
    out.coll = true;
    opts.sort_by_key(|v| v.len());
    let mut nodes = 0u64;
    let r = dfs(&opts, 0, 0, &mut nodes, dfs_budget);
    match r {
        Some(true) => out.fit = true,
        Some(false) => {}
        None => out.undecided = true,
    }
    out
}

fn dfs(opts: &[Vec<u64>], i: usize, acc: u64, nodes: &mut u64, budget: u64) -> Option<bool> {
    if i == opts.len() {
        return Some(true);
    }
    for &m in &opts[i] {
        *nodes += 1;
        if *nodes > budget {
            return None;
        }
        if acc & m == 0 {
            match dfs(opts, i + 1, acc | m, nodes, budget) {
                Some(true) => return Some(true),
                None => return None,
                _ => {}
            }
        }
    }
    Some(false)
}

/// Slow, naive CSP: assign every used variable a value in turn (BFS order is
/// NOT used: plain index order), checking every constraint once both ends are
/// assigned, and injectivity within a group. Independent of the tree/mask code.
fn naive_exists(anc: &[Anc], keys: &[u8], g4: bool, s: Sg, budget: &mut u64) -> Option<bool> {
    let (a, b) = match s {
        Sg::Vig => (-1i32, 1i32),
        Sg::Beau => (1, 1),
        Sg::Var => (1, -1),
    };
    let nvar = if g4 { 52 } else { 26 };
    let mut cons: Vec<(usize, usize, i32)> = vec![];
    let mut used = vec![false; nvar];
    for (j, x) in anc.iter().enumerate() {
        let u = x.p as usize;
        let v = if g4 { 26 + x.c as usize } else { x.c as usize };
        cons.push((u, v, keys[j] as i32));
        used[u] = true;
        used[v] = true;
    }
    // order: most-constrained-first by degree, then index (different from BFS)
    // greedy max-connectivity order: next var = most constraints to already-ordered vars,
    // ties by degree then index
    let cand: Vec<usize> = (0..nvar).filter(|&v| used[v]).collect();
    let deg = |v: usize| cons.iter().filter(|c| c.0 == v || c.1 == v).count();
    let mut vars: Vec<usize> = vec![];
    let mut inl = vec![false; nvar];
    while vars.len() < cand.len() {
        let best = *cand
            .iter()
            .filter(|&&v| !inl[v])
            .max_by_key(|&&v| {
                let conn = cons.iter().filter(|c| (c.0 == v && inl[c.1]) || (c.1 == v && inl[c.0])).count();
                (conn, deg(v), std::cmp::Reverse(v))
            })
            .unwrap();
        inl[best] = true;
        vars.push(best);
    }
    let mut val = vec![-1i32; nvar];
    let mut usedv = [[false; 26]; 2];
    fn rec(
        idx: usize,
        vars: &[usize],
        cons: &[(usize, usize, i32)],
        val: &mut Vec<i32>,
        usedv: &mut [[bool; 26]; 2],
        a: i32,
        b: i32,
        g4: bool,
        budget: &mut u64,
    ) -> Option<bool> {
        if idx == vars.len() {
            return Some(true);
        }
        let x = vars[idx];
        let g = if g4 && x >= 26 { 1 } else { 0 };
        for v in 0..26i32 {
            if *budget == 0 {
                return None;
            }
            *budget -= 1;
            if usedv[g][v as usize] {
                continue;
            }
            val[x] = v;
            let mut ok = true;
            for &(u, w, k) in cons {
                if (u == x || w == x) && val[u] >= 0 && val[w] >= 0 {
                    if (a * val[u] + b * val[w] - k).rem_euclid(26) != 0 {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                usedv[g][v as usize] = true;
                let r = rec(idx + 1, vars, cons, val, usedv, a, b, g4, budget);
                usedv[g][v as usize] = false;
                match r {
                    Some(true) => {
                        val[x] = -1;
                        return Some(true);
                    }
                    None => {
                        val[x] = -1;
                        return None;
                    }
                    _ => {}
                }
            }
            val[x] = -1;
        }
        Some(false)
    }
    rec(0, &vars, &cons, &mut val, &mut usedv, a, b, g4, budget)
}

// ---------------- cell enumeration ----------------
// class index: variant*3 + sign
const NCLASS: usize = 12;
fn cname(ci: usize) -> String {
    format!("G{} {}", ci / 3 + 1, sname(SIGNS[ci % 3]))
}

#[derive(Clone, Default)]
struct CellRes {
    fit: [u64; NCLASS],
    cyc: [u64; NCLASS],
    coll: [u64; NCLASS],
    undecided: [u64; NCLASS],
    fits: Vec<Vec<u64>>, // fit window indices per class (only if keep)
}

struct Ctx {
    anc: Vec<Anc>,
    bins: Vec<Option<Bin>>, // per class, for G3/G4
}

fn make_ctx(ct: &[u8]) -> Ctx {
    let anc = anchors_of(ct);
    let mut bins = vec![];
    for ci in 0..NCLASS {
        let var = ci / 3;
        let s = SIGNS[ci % 3];
        bins.push(if var >= 2 { Some(build_bin(&anc, var == 3, s)) } else { None });
    }
    Ctx { anc, bins }
}

fn eval_classes(ctx: &Ctx, keys: &[u8], mask: u32, out: &mut [BinOut; NCLASS]) {
    for ci in 0..NCLASS {
        if mask >> ci & 1 == 0 {
            continue;
        }
        let s = SIGNS[ci % 3];
        out[ci] = match ci / 3 {
            0 => {
                let ok = g1(&ctx.anc, keys, s);
                BinOut { cyc: ok, coll: ok, fit: ok, undecided: false }
            }
            1 => {
                let ok = g2(&ctx.anc, keys, s);
                BinOut { cyc: ok, coll: ok, fit: ok, undecided: false }
            }
            _ => bin_check(ctx.bins[ci].as_ref().unwrap(), keys, 50_000_000),
        };
    }
}

fn run_cell(ctx: &Ctx, m: u32, l: usize, mask: u32, keep: bool, threads: usize) -> CellRes {
    let coef = coef_matrix(m, l);
    let at: Vec<usize> = ctx.anc.iter().map(|a| a.t).collect();
    // per anchor coefficient rows
    let rows: Vec<Vec<u32>> = at.iter().map(|&t| coef[t].clone()).collect();
    let nprefix = (m as u64).pow((l - 1) as u32);
    let chunk = 1000u64.max(nprefix / (threads as u64 * 64)).min(nprefix);
    let next = AtomicU64::new(0);
    let total = Mutex::new(CellRes { fits: vec![vec![]; NCLASS], ..Default::default() });
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| {
                let mut loc = CellRes { fits: vec![vec![]; NCLASS], ..Default::default() };
                let mut keys = [0u8; 24];
                let mut base = [0u32; 24];
                let mut outs = [BinOut::default(); NCLASS];
                loop {
                    let st = next.fetch_add(chunk, Ordering::Relaxed);
                    if st >= nprefix {
                        break;
                    }
                    let en = (st + chunk).min(nprefix);
                    for pre in st..en {
                        // decode prefix digits w_0..w_{l-2} (w_0 most significant)
                        let mut w = vec![0u32; l];
                        let mut x = pre;
                        for d in (0..l - 1).rev() {
                            w[d] = (x % m as u64) as u32;
                            x /= m as u64;
                        }
                        for j in 0..24 {
                            let mut s = 0u32;
                            for d in 0..l - 1 {
                                s += rows[j][d] * w[d];
                            }
                            base[j] = s % m;
                        }
                        for dl in 0..m {
                            for j in 0..24 {
                                keys[j] = ((base[j] + dl * rows[j][l - 1]) % m) as u8;
                            }
                            eval_classes(ctx, &keys, mask, &mut outs);
                            let widx = pre * m as u64 + dl as u64;
                            for ci in 0..NCLASS {
                                if mask >> ci & 1 == 0 {
                                    continue;
                                }
                                let o = outs[ci];
                                loc.cyc[ci] += o.cyc as u64;
                                loc.coll[ci] += o.coll as u64;
                                loc.fit[ci] += o.fit as u64;
                                loc.undecided[ci] += o.undecided as u64;
                                if keep && o.fit {
                                    loc.fits[ci].push(widx);
                                }
                            }
                        }
                    }
                }
                let mut t = total.lock().unwrap();
                for ci in 0..NCLASS {
                    t.cyc[ci] += loc.cyc[ci];
                    t.coll[ci] += loc.coll[ci];
                    t.fit[ci] += loc.fit[ci];
                    t.undecided[ci] += loc.undecided[ci];
                    let v = std::mem::take(&mut loc.fits[ci]);
                    t.fits[ci].extend(v);
                }
            });
        }
    });
    let mut r = total.into_inner().unwrap();
    for v in r.fits.iter_mut() {
        v.sort();
    }
    r
}

fn decode_window(widx: u64, m: u32, l: usize) -> Vec<u32> {
    let mut w = vec![0u32; l];
    let mut x = widx;
    for d in (0..l).rev() {
        w[d] = (x % m as u64) as u32;
        x /= m as u64;
    }
    w
}

fn keys_at(anc: &[Anc], stream: &[u32]) -> Vec<u8> {
    anc.iter().map(|a| stream[a.t] as u8).collect()
}

fn fnv(v: &[u64]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &x in v {
        h ^= x;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

const CELLS: [(u32, usize); 12] = [
    (10, 2), (10, 3), (10, 4), (10, 5), (10, 6), (10, 7), (10, 8),
    (26, 2), (26, 3), (26, 4), (26, 5), (26, 6),
];

fn shuffled(seed: u64) -> Vec<u8> {
    let mut v = letters(CT);
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    v.shuffle(&mut rng);
    v
}

// ---------------- encryption (planted control) ----------------
fn rand_perm(rng: &mut ChaCha8Rng) -> Vec<u8> {
    let mut v: Vec<u8> = (0..26).collect();
    v.shuffle(rng);
    v
}
fn inv(p: &[u8]) -> Vec<u8> {
    let mut q = vec![0u8; 26];
    for (i, &x) in p.iter().enumerate() {
        q[x as usize] = i as u8;
    }
    q
}

/// Encrypt full 97 letters with stream k (k[0..97]). Alphabets given as
/// letter->index maps (a1 = M or P, a2 = C).
fn encrypt(var: usize, s: Sg, pt: &[u8], k: &[u32], a1: &[u8], a2: &[u8]) -> Vec<u8> {
    let a1i = inv(a1);
    let a2i = inv(a2);
    pt.iter()
        .enumerate()
        .map(|(i, &p)| {
            let kk = k[i] as u8;
            match var {
                0 => a1i[f(s, p, kk) as usize],          // c = M^{-1}... : M(c) idx = f(S(p),k)
                1 => f(s, a1[p as usize], kk),            // S(c) = f(P(p),k)
                2 => a1i[f(s, a1[p as usize], kk) as usize], // M(c) = f(M(p),k)
                _ => a2i[f(s, a1[p as usize], kk) as usize], // C(c) = f(P(p),k)
            }
        })
        .collect()
}

fn full_stream(primer: &[u32], m: u32, n: usize) -> Vec<u32> {
    let l = primer.len();
    let mut k = primer.to_vec();
    while k.len() < n {
        let t = k.len();
        k.push((k[t - l] + k[t - l + 1]) % m);
    }
    k
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    let threads: usize = std::env::var("THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(10);
    match cmd {
        "structure" => cmd_structure(),
        "k4" => cmd_k4(threads),
        "control" => cmd_control(threads),
        "null" => {
            let from: u64 = args[2].parse().unwrap();
            let to: u64 = args[3].parse().unwrap();
            let maxl10: usize = args[4].parse().unwrap();
            let maxl26: usize = args[5].parse().unwrap();
            let mask: u32 = u32::from_str_radix(&args[6], 16).unwrap();
            cmd_null(from, to, maxl10, maxl26, mask, threads)
        }
        "crosscheck" => cmd_crosscheck(threads),
        "allcyc" => cmd_allcyc(),
        "shuffles" => {
            for seed in 1..=200u64 {
                let v = shuffled(seed);
                println!("{seed} {}", v.iter().map(|&x| (x + b'A') as char).collect::<String>());
            }
        }
        _ => eprintln!("usage: structure | k4 | control | null FROM TO MAXL10 MAXL26 MASKHEX | crosscheck"),
    }
}

fn cmd_structure() {
    for (name, ct) in [("K4".to_string(), letters(CT))] {
        let ctx = make_ctx(&ct);
        println!("{name}: anchors (pos p c):");
        for a in &ctx.anc {
            print!("{}:{}{} ", a.t + 21, (a.p + b'A') as char, (a.c + b'A') as char);
        }
        println!();
        for ci in 6..12 {
            let b = ctx.bins[ci].as_ref().unwrap();
            let nv: usize = b.comps.iter().map(|c| c.len()).sum();
            println!(
                "{}: vars={} comps={} nontree={} (edges {:?}, coef {:?}) comp sizes {:?}",
                cname(ci),
                nv,
                b.comps.len(),
                b.nontree.len(),
                b.nontree.iter().map(|&j| ctx.anc[j].t + 21).collect::<Vec<_>>(),
                b.nt_coef,
                b.comps.iter().map(|c| c.len()).collect::<Vec<_>>()
            );
        }
    }
    // cycle-rank distribution over shuffles for G4 (difference form)
    let mut hist = BTreeMap::new();
    let mut hist3 = BTreeMap::new();
    for seed in 1..=200u64 {
        let ctx = make_ctx(&shuffled(seed));
        let b = ctx.bins[9].as_ref().unwrap();
        *hist.entry(b.nontree.len()).or_insert(0) += 1;
        let b3 = ctx.bins[6].as_ref().unwrap();
        *hist3.entry(b3.nontree.len()).or_insert(0) += 1;
    }
    println!("G4 cycle rank over 200 shuffles: {:?}", hist);
    println!("G3 cycle rank over 200 shuffles: {:?}", hist3);
    let _ = std::io::stdout().flush();
}

fn cmd_k4(threads: usize) {
    let ctx = make_ctx(&letters(CT));
    println!("cell\tclass\tcyc_pass\tcoll_pass\tfit\tundecided\tfit_hash");
    for &(m, l) in &CELLS {
        let t0 = std::time::Instant::now();
        let r = run_cell(&ctx, m, l, (1 << NCLASS) - 1, true, threads);
        for ci in 0..NCLASS {
            println!(
                "m={m} L={l}\t{}\t{}\t{}\t{}\t{}\t{:016x}",
                cname(ci),
                r.cyc[ci],
                r.coll[ci],
                r.fit[ci],
                r.undecided[ci],
                fnv(&r.fits[ci])
            );
        }
        // equivalence checks
        let eq = |a: usize, b: usize| r.fits[a] == r.fits[b];
        println!(
            "m={m} L={l}\tEQUIV G1beau=var:{} G2vig=beau:{} G3vig=var:{} G4vig=beau:{} G4vig=var:{}\t({:.1}s)",
            eq(1, 2), eq(3, 4), eq(6, 8), eq(9, 10), eq(9, 11),
            t0.elapsed().as_secs_f64()
        );
        // G4: check unit closure at m=26
        if m == 26 && !r.fits[9].is_empty() {
            let set: std::collections::HashSet<u64> = r.fits[9].iter().cloned().collect();
            let mut closed = true;
            for &wi in &r.fits[9] {
                let w = decode_window(wi, m, l);
                for u in [3u32, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25] {
                    let mut x = 0u64;
                    for &d in &w {
                        x = x * 26 + ((d * u) % 26) as u64;
                    }
                    if !set.contains(&x) {
                        closed = false;
                    }
                }
            }
            println!("m={m} L={l}\tG4 unit-closed: {closed}");
        }
        if !r.fits[9].is_empty() && r.fits[9].len() <= 50 {
            for &wi in &r.fits[9] {
                println!("m={m} L={l}\tG4vig fit window {:?}", decode_window(wi, m, l));
            }
        }
        let _ = std::io::stdout().flush();
    }
}

fn cmd_control(threads: usize) {
    // planted: for every class and cell, 3 random planted configurations.
    // Plaintext: random letters with the two anchor words at their positions.
    let mut rng = ChaCha8Rng::seed_from_u64(0xC0FFEE);
    let mut accepted = 0;
    let mut total = 0;
    let mut fullcount_ok = 0;
    let mut fullcount_n = 0;
    println!("class\tm\tL\ttrial\tplanted_ok\trandom_windows_fit_frac\tfull_count(if small)");
    for &(m, l) in &CELLS {
        for ci in 0..NCLASS {
            let var = ci / 3;
            let s = SIGNS[ci % 3];
            for trial in 0..3 {
                let mut pt: Vec<u8> = (0..97).map(|_| rng.random_range(0..26u8)).collect();
                for (i, p) in letters(W1).into_iter().enumerate() {
                    pt[S1 + i] = p;
                }
                for (i, p) in letters(W2).into_iter().enumerate() {
                    pt[S2 + i] = p;
                }
                let primer: Vec<u32> = (0..l).map(|_| rng.random_range(0..m)).collect();
                let k = full_stream(&primer, m, 97);
                let a1 = rand_perm(&mut rng);
                let a2 = rand_perm(&mut rng);
                let ct = encrypt(var, s, &pt, &k, &a1, &a2);
                let ctx = make_ctx(&ct);
                // window at positions 21..21+L-1 of the true stream
                let w: Vec<u32> = k[21..21 + l].to_vec();
                let st = stream_from_window(&w, m);
                // sanity: regenerated stream equals true stream on 21..=73
                assert_eq!(&st[..], &k[21..74]);
                let keys = keys_at(&ctx.anc, &st);
                let mut outs = [BinOut::default(); NCLASS];
                eval_classes(&ctx, &keys, 1 << ci, &mut outs);
                let ok = outs[ci].fit;
                total += 1;
                accepted += ok as usize;
                // random windows
                let nr = 20000;
                let mut fitr = 0;
                for _ in 0..nr {
                    let wr: Vec<u32> = (0..l).map(|_| rng.random_range(0..m)).collect();
                    let kr = keys_at(&ctx.anc, &stream_from_window(&wr, m));
                    eval_classes(&ctx, &kr, 1 << ci, &mut outs);
                    fitr += outs[ci].fit as usize;
                }
                let mut fc = String::from("-");
                if trial == 0 && (m as u64).pow(l as u32) <= 1_000_000 {
                    let r = run_cell(&ctx, m, l, 1 << ci, true, threads);
                    let mut widx = 0u64;
                    for &d in &w {
                        widx = widx * m as u64 + d as u64;
                    }
                    let contains = r.fits[ci].binary_search(&widx).is_ok();
                    fullcount_n += 1;
                    fullcount_ok += contains as usize;
                    fc = format!("{} (contains planted: {contains})", r.fit[ci]);
                }
                println!(
                    "{}\t{m}\t{l}\t{trial}\t{ok}\t{:.6}\t{fc}",
                    cname(ci),
                    fitr as f64 / nr as f64
                );
            }
        }
        let _ = std::io::stdout().flush();
    }
    println!("PLANTED ACCEPTED {accepted}/{total}; full-enumeration contains planted {fullcount_ok}/{fullcount_n}");
}

fn cmd_null(from: u64, to: u64, maxl10: usize, maxl26: usize, mask: u32, threads: usize) {
    println!("seed\tcell\tclass\tcyc_pass\tcoll_pass\tfit\tundecided");
    for seed in from..=to {
        let ctx = make_ctx(&shuffled(seed));
        for &(m, l) in &CELLS {
            if (m == 10 && l > maxl10) || (m == 26 && l > maxl26) {
                continue;
            }
            let r = run_cell(&ctx, m, l, mask, false, threads);
            for ci in 0..NCLASS {
                if mask >> ci & 1 == 0 {
                    continue;
                }
                println!(
                    "{seed}\tm={m} L={l}\t{}\t{}\t{}\t{}\t{}",
                    cname(ci), r.cyc[ci], r.coll[ci], r.fit[ci], r.undecided[ci]
                );
            }
            let _ = std::io::stdout().flush();
        }
    }
}

fn cmd_crosscheck(_threads: usize) {
    // Compare fast bin_check with the naive CSP on (a) K4 streams that pass the
    // cycle filter, and (b) random streams on shuffled / planted ciphertexts.
    let mut rng = ChaCha8Rng::seed_from_u64(424242);
    let mut agree = 0u64;
    let mut disagree = 0u64;
    let mut naive_undec = 0u64;
    let mut tested_fit = 0u64;
    let mut cts: Vec<(String, Vec<u8>)> = vec![("K4".into(), letters(CT))];
    for seed in 1..=10u64 {
        cts.push((format!("shuffle{seed}"), shuffled(seed)));
    }
    for (name, ct) in &cts {
        let ctx = make_ctx(ct);
        for &(m, l) in &[(10u32, 4usize), (10, 6), (26, 3), (26, 5)] {
            for ci in 6..12 {
                let s = SIGNS[ci % 3];
                let bs = ctx.bins[ci].as_ref().unwrap();
                let mut n = 0;
                let mut tries = 0;
                while n < 60 && tries < 3_000_000 {
                    tries += 1;
                    let w: Vec<u32> = (0..l).map(|_| rng.random_range(0..m)).collect();
                    let keys = keys_at(&ctx.anc, &stream_from_window(&w, m));
                    let fast = bin_check(bs, &keys, 1 << 40);
                    // test every stream passing the cycle filter, plus 1 in 2000 others
                    if !fast.cyc && tries % 2000 != 0 {
                        continue;
                    }
                    n += 1;
                    let mut budget = 20_000_000u64;
                    match naive_exists(&ctx.anc, &keys, ci / 3 == 3, s, &mut budget) {
                        Some(x) => {
                            if x == fast.fit {
                                agree += 1;
                            } else {
                                disagree += 1;
                                println!("DISAGREE {name} m={m} L={l} {} w={w:?} fast={} naive={x}", cname(ci), fast.fit);
                            }
                            tested_fit += x as u64;
                        }
                        None => naive_undec += 1,
                    }
                }
            }
        }
        println!("{name}: agree={agree} disagree={disagree} naive_undecided={naive_undec} fits_among_tested={tested_fit}");
        let _ = std::io::stdout().flush();
    }
}

/// For K4, every stream passing the cycle filter in any G3/G4 class is
/// re-decided by the naive CSP (exhaustive, no budget limit hit expected).
fn cmd_allcyc() {
    let ctx = make_ctx(&letters(CT));
    for &(m, l) in &CELLS {
        let coef = coef_matrix(m, l);
        let total = (m as u64).pow(l as u32);
        for ci in 6..12 {
            let bs = ctx.bins[ci].as_ref().unwrap();
            let s = SIGNS[ci % 3];
            let (mut ncyc, mut fastfit, mut naivefit, mut undec, mut dis) = (0u64, 0u64, 0u64, 0u64, 0u64);
            // G4 at large cells has too many cycle passes for the naive solver: cap
            if ci >= 9 && total > 1_000_000 { continue; }
            for widx in 0..total {
                let w = decode_window(widx, m, l);
                let keys: Vec<u8> = ctx.anc.iter().map(|a| {
                    let mut x = 0u32; for d in 0..l { x += coef[a.t][d] * w[d]; } (x % m) as u8 }).collect();
                let fast = bin_check(bs, &keys, 1 << 40);
                if !fast.cyc { continue; }
                ncyc += 1;
                fastfit += fast.fit as u64;
                let mut budget = 2_000_000_000u64;
                match naive_exists(&ctx.anc, &keys, ci >= 9, s, &mut budget) {
                    Some(x) => { naivefit += x as u64; if x != fast.fit { dis += 1; } }
                    None => undec += 1,
                }
            }
            println!("m={m} L={l} {}: cyc_pass={ncyc} fast_fit={fastfit} naive_fit={naivefit} naive_undecided={undec} disagree={dis}", cname(ci));
            let _ = std::io::stdout().flush();
        }
    }
}
