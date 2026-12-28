//! Independent exact solver for H10-03 (d): Quagmire III (one free alphabet M) and
//! Quagmire IV (free plaintext alphabet P, free ciphertext alphabet C) with a periodic
//! key, anchors at 21..33 (key column i mod p) and 63..73 (key column (i+s) mod p).
//!
//! Sign convention (src/eliminate.rs Sign::key): k = B(c) - A(p) (Vigenere),
//! k = B(c) + A(p) (Beaufort), k = A(p) - B(c) (variant). Variant has the same
//! feasibility as Vigenere because each column key is a free value (k -> -k).
//! Equation stored as k = B + sigma*A with sigma = -1 (Vig) or +1 (Beaufort).
//!
//! Written from the preregistration text only; it does not use the repo's code.
//! Symmetry breaking (exact, see verify notes): M -> u*M + t (u a unit mod 26) maps
//! solutions to solutions in QIII (both signs); P -> u*P + t1, C -> u*C + t2 in QIV.
//! We fix one letter to 0 and a second (plaintext side) letter to {1, 2, 13}.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const CT: &str = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
const UNSET: u8 = 255;

fn anchor_positions() -> Vec<(usize, u8)> {
    let mut v = Vec::new();
    for (start, w) in [(21usize, "EASTNORTHEAST"), (63usize, "BERLINCLOCK")] {
        for (j, b) in w.bytes().enumerate() {
            v.push((start + j, b - b'A'));
        }
    }
    assert_eq!(v.len(), 24);
    v
}

fn column(i: usize, p: usize, s: usize) -> usize {
    if i < 63 { i % p } else { (i + s) % p }
}

/// Groups of anchor indices (0..24) sharing a column, only groups of size >= 2, canonical.
fn partition(p: usize, s: usize) -> Vec<Vec<usize>> {
    let pos = anchor_positions();
    let mut m: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, (i, _)) in pos.iter().enumerate() {
        m.entry(column(*i, p, s)).or_default().push(idx);
    }
    let mut g: Vec<Vec<usize>> = m.into_values().filter(|g| g.len() >= 2).collect();
    g.sort();
    g
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind { III, IV }

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 { self.next() % n }
    fn perm(&mut self) -> [u8; 26] {
        let mut a = [0u8; 26];
        for i in 0..26 { a[i] = i as u8; }
        for i in (1..26).rev() { let j = self.below(i as u64 + 1) as usize; a.swap(i, j); }
        a
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Res { Possible, Impossible, Undecided }

struct Problem {
    domain: Vec<u8>, // 0 = plaintext-side alphabet, 1 = ciphertext-side alphabet, 2 = key
    eqs: Vec<[usize; 3]>, // (b var, a var, k var): k = b + sigma*a
    sigma: i32,
    watch: Vec<Vec<usize>>,
    /// letter -> var, per side (for QIII both sides use side 0)
    lvar: [[usize; 26]; 2],
    fixed0: Vec<usize>, // vars fixed to 0
    branch_small: Option<usize>, // var restricted to {1,2,13}
}

fn build(kind: Kind, sigma: i32, anc: &[(u8, u8)], groups: &[Vec<usize>]) -> Problem {
    let mut domain = Vec::new();
    let mut lvar = [[usize::MAX; 26]; 2];
    let mut eqs = Vec::new();
    let mut deg: BTreeMap<usize, usize> = BTreeMap::new();
    for g in groups {
        let kv = domain.len();
        domain.push(2u8);
        for &j in g {
            let (pl, cl) = anc[j];
            let pside = 0usize;
            let cside = if kind == Kind::III { 0 } else { 1 };
            if lvar[pside][pl as usize] == usize::MAX { lvar[pside][pl as usize] = domain.len(); domain.push(pside as u8); }
            if lvar[cside][cl as usize] == usize::MAX { lvar[cside][cl as usize] = domain.len(); domain.push(cside as u8); }
            let a = lvar[pside][pl as usize];
            let b = lvar[cside][cl as usize];
            eqs.push([b, a, kv]);
            *deg.entry(a).or_default() += 1;
            *deg.entry(b).or_default() += 1;
        }
    }
    let n = domain.len();
    let mut watch = vec![Vec::new(); n];
    for (e, q) in eqs.iter().enumerate() {
        watch[q[0]].push(e);
        if q[1] != q[0] { watch[q[1]].push(e); }
        watch[q[2]].push(e);
    }
    // symmetry breaking choices
    let by_deg = |side: u8| -> Vec<usize> {
        let mut v: Vec<usize> = (0..n).filter(|&v| domain[v] == side).collect();
        v.sort_by_key(|v| std::cmp::Reverse(deg.get(v).copied().unwrap_or(0)));
        v
    };
    let mut fixed0 = Vec::new();
    let mut branch_small = None;
    let plain = by_deg(0);
    if !plain.is_empty() { fixed0.push(plain[0]); }
    if kind == Kind::IV {
        let ciph = by_deg(1);
        if !ciph.is_empty() { fixed0.push(ciph[0]); }
    }
    if plain.len() >= 2 { branch_small = Some(plain[1]); }
    Problem { domain, eqs, sigma, watch, lvar, fixed0, branch_small }
}

struct Solver<'a> {
    pr: &'a Problem,
    val: Vec<u8>,
    used: [u32; 2],
    trail: Vec<usize>,
    queue: Vec<usize>,
    nodes: u64,
    budget: u64,
}

impl<'a> Solver<'a> {
    fn new(pr: &'a Problem, budget: u64) -> Self {
        Solver { pr, val: vec![UNSET; pr.domain.len()], used: [0, 0], trail: Vec::new(), queue: Vec::new(), nodes: 0, budget }
    }
    fn assign(&mut self, v: usize, x: u8) -> bool {
        if self.val[v] != UNSET { return self.val[v] == x; }
        let d = self.pr.domain[v] as usize;
        if d < 2 {
            if self.used[d] & (1 << x) != 0 { return false; }
            self.used[d] |= 1 << x;
        }
        self.val[v] = x;
        self.trail.push(v);
        self.queue.push(v);
        true
    }
    fn undo(&mut self, mark: usize) {
        while self.trail.len() > mark {
            let v = self.trail.pop().unwrap();
            let d = self.pr.domain[v] as usize;
            if d < 2 { self.used[d] &= !(1 << self.val[v]); }
            self.val[v] = UNSET;
        }
        self.queue.clear();
    }
    fn propagate(&mut self) -> bool {
        let sg = self.pr.sigma;
        while let Some(v) = self.queue.pop() {
            for wi in 0..self.pr.watch[v].len() {
                let e = self.pr.watch[v][wi];
                let [b, a, k] = self.pr.eqs[e];
                let (vb, va, vk) = (self.val[b], self.val[a], self.val[k]);
                if a == b {
                    // self-encryption under one shared alphabet: k = (1 + sigma) * M(x)
                    if va != UNSET {
                        let need = (((1 + sg) * va as i32).rem_euclid(26)) as u8;
                        if !self.assign(k, need) { self.queue.clear(); return false; }
                    } else if vk != UNSET {
                        if sg == -1 && vk != 0 { self.queue.clear(); return false; }
                        if sg == 1 && vk % 2 == 1 { self.queue.clear(); return false; }
                    }
                    continue;
                }
                let kb = vb != UNSET; let ka = va != UNSET; let kk = vk != UNSET;
                let ok = match (kb, ka, kk) {
                    (true, true, true) => (vb as i32 + sg * va as i32).rem_euclid(26) as u8 == vk,
                    (true, true, false) => { let x = (vb as i32 + sg * va as i32).rem_euclid(26) as u8; self.assign(k, x) }
                    (true, false, true) => { let x = (sg * (vk as i32 - vb as i32)).rem_euclid(26) as u8; self.assign(a, x) }
                    (false, true, true) => { let x = (vk as i32 - sg * va as i32).rem_euclid(26) as u8; self.assign(b, x) }
                    _ => true,
                };
                if !ok { self.queue.clear(); return false; }
            }
        }
        true
    }
    fn choose(&self) -> Option<usize> {
        let mut best: Option<(usize, usize, usize)> = None;
        for v in 0..self.val.len() {
            if self.val[v] != UNSET { continue; }
            let mut score = 0;
            for &e in &self.pr.watch[v] {
                let q = self.pr.eqs[e];
                if q[0] == q[1] { continue; }
                let known = q.iter().filter(|&&u| u != v && self.val[u] != UNSET).count();
                if known == 1 { score += 1; }
            }
            let deg = self.pr.watch[v].len();
            let key = (score, deg, usize::MAX - v);
            if best.map_or(true, |b| (key.0, key.1, key.2) > (b.0, b.1, b.2)) { best = Some(key); }
        }
        best.map(|b| usize::MAX - b.2)
    }
    fn dfs(&mut self) -> Res {
        let v = match self.choose() { None => return Res::Possible, Some(v) => v };
        let d = self.pr.domain[v] as usize;
        for x in 0..26u8 {
            if d < 2 && self.used[d] & (1 << x) != 0 { continue; }
            self.nodes += 1;
            if self.nodes > self.budget { return Res::Undecided; }
            let mark = self.trail.len();
            if self.assign(v, x) && self.propagate() {
                match self.dfs() {
                    Res::Possible => return Res::Possible,
                    Res::Undecided => return Res::Undecided,
                    Res::Impossible => {}
                }
            }
            self.undo(mark);
        }
        Res::Impossible
    }
    fn solve(&mut self) -> Res {
        for &v in &self.pr.fixed0.clone() {
            if !self.assign(v, 0) || !self.propagate() { return Res::Impossible; }
        }
        let base = self.trail.len();
        let small: Vec<u8> = match self.pr.branch_small {
            Some(v) if self.val[v] == UNSET => vec![1, 2, 13],
            _ => vec![UNSET],
        };
        let mut undecided = false;
        for x in small {
            if x != UNSET {
                self.nodes += 1;
                if !self.assign(self.pr.branch_small.unwrap(), x) || !self.propagate() { self.undo(base); continue; }
            }
            match self.dfs() {
                Res::Possible => return Res::Possible,
                Res::Undecided => { undecided = true; break; }
                Res::Impossible => {}
            }
            self.undo(base);
        }
        if undecided { Res::Undecided } else { Res::Impossible }
    }
}

/// Complete the partial alphabets and check all 24 anchors re-encrypt under one key per column.
fn verify(kind: Kind, sigma: i32, pr: &Problem, val: &[u8], anc_all: &[(usize, u8, u8)], p: usize, s: usize) -> (bool, String, String) {
    let mut alph = [[UNSET; 26]; 2];
    let nside = if kind == Kind::III { 1 } else { 2 };
    for side in 0..nside {
        let mut used = [false; 26];
        for l in 0..26 {
            let v = pr.lvar[side][l];
            if v != usize::MAX && val[v] != UNSET { alph[side][l] = val[v]; assert!(!used[val[v] as usize]); used[val[v] as usize] = true; }
        }
        let mut free = (0..26u8).filter(|x| !used[*x as usize]);
        for l in 0..26 { if alph[side][l] == UNSET { alph[side][l] = free.next().unwrap(); } }
    }
    if kind == Kind::III { alph[1] = alph[0]; }
    let mut keys: BTreeMap<usize, u8> = BTreeMap::new();
    let mut ok = true;
    for &(i, pl, cl) in anc_all {
        let k = (alph[1][cl as usize] as i32 + sigma * alph[0][pl as usize] as i32).rem_euclid(26) as u8;
        let c = column(i, p, s);
        if *keys.entry(c).or_insert(k) != k { ok = false; }
    }
    let show = |a: &[u8; 26]| -> String {
        let mut order = [b'?'; 26];
        for l in 0..26 { order[a[l] as usize] = b'A' + l as u8; }
        String::from_utf8(order.to_vec()).unwrap()
    };
    (ok, show(&alph[0]), show(&alph[1]))
}

fn anchors_of(ct: &[u8]) -> Vec<(usize, u8, u8)> {
    anchor_positions().into_iter().map(|(i, pl)| (i, pl, ct[i] - b'A')).collect()
}

struct Outcome { res: Res, nodes: u64, verified: Option<bool>, wit: String }

fn solve_cell(kind: Kind, sigma: i32, ct: &[u8], p: usize, s: usize, budget: u64) -> Outcome {
    let anc_all = anchors_of(ct);
    let anc: Vec<(u8, u8)> = anc_all.iter().map(|x| (x.1, x.2)).collect();
    let groups = partition(p, s);
    // Exact precheck: Quagmire III/IV imply a per-column bijection (general periodic
    // substitution). Within a column, equal plaintext <=> equal ciphertext.
    for g in &groups {
        for x in 0..g.len() { for y in 0..x {
            let (a, b) = (anc[g[x]], anc[g[y]]);
            if (a.0 == b.0) != (a.1 == b.1) { return Outcome { res: Res::Impossible, nodes: 0, verified: None, wit: "bijection-precheck".into() }; }
        }}
    }
    let pr = build(kind, sigma, &anc, &groups);
    let mut sv = Solver::new(&pr, budget);
    let res = sv.solve();
    let (verified, wit) = if res == Res::Possible {
        let (ok, a, b) = verify(kind, sigma, &pr, &sv.val, &anc_all, p, s);
        (Some(ok), format!("{}/{}", a, b))
    } else { (None, String::new()) };
    Outcome { res, nodes: sv.nodes, verified, wit }
}

fn parse_ks(s: &str) -> (Kind, i32) {
    match s {
        "III-V" => (Kind::III, -1),
        "III-B" => (Kind::III, 1),
        "IV-V" => (Kind::IV, -1),
        "IV-B" => (Kind::IV, 1),
        _ => panic!("kind-sign must be III-V, III-B, IV-V, IV-B"),
    }
}

fn rs(r: Res) -> &'static str { match r { Res::Possible => "solvable", Res::Impossible => "impossible", Res::Undecided => "undecided" } }

fn cells() -> Vec<(usize, usize)> { (1..=26).flat_map(|p| (0..p).map(move |s| (p, s))).collect() }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args[1].as_str() {
        // cell KS p s budget
        "cell" => {
            let (k, sg) = parse_ks(&args[2]);
            let p: usize = args[3].parse().unwrap();
            let s: usize = args[4].parse().unwrap();
            let budget: f64 = args[5].parse().unwrap();
            let t = std::time::Instant::now();
            let o = solve_cell(k, sg, CT.as_bytes(), p, s, budget as u64);
            println!("{}\t{}\t{}\t{}\t{}\t{:?}\t{}\t{:.1}s", args[2], p, s, rs(o.res), o.nodes, o.verified, o.wit, t.elapsed().as_secs_f64());
        }
        // texts FILE KS[,KS..] budget threads [cells=all|reps]
        // FILE: lines "label CIPHERTEXT". Solves one representative cell per distinct partition.
        "texts" => {
            let text = std::fs::read_to_string(&args[2]).unwrap();
            let lines: Vec<(String, Vec<u8>)> = text.lines().filter(|l| !l.trim().is_empty()).map(|l| {
                let mut it = l.split_whitespace();
                (it.next().unwrap().to_string(), it.next().unwrap().as_bytes().to_vec())
            }).collect();
            let kss: Vec<String> = args[3].split(',').map(|s| s.to_string()).collect();
            let budget: f64 = args[4].parse().unwrap();
            let threads: usize = args[5].parse().unwrap();
            let mut reps: BTreeMap<Vec<Vec<usize>>, (usize, usize)> = BTreeMap::new();
            for (p, s) in cells() { reps.entry(partition(p, s)).or_insert((p, s)); }
            let reps: Vec<(usize, usize)> = reps.values().copied().collect();
            let mut tasks = Vec::new();
            for (li, _) in lines.iter().enumerate() { for ks in &kss { for &(p, s) in &reps { tasks.push((li, ks.clone(), p, s)); } } }
            // hardest-looking first is unknown; interleave
            let next = AtomicUsize::new(0);
            let out = Mutex::new(std::io::stdout());
            std::thread::scope(|sc| {
                for _ in 0..threads {
                    sc.spawn(|| loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        if i >= tasks.len() { break; }
                        let (li, ks, p, s) = &tasks[i];
                        let (k, sg) = parse_ks(ks);
                        let t = std::time::Instant::now();
                        let o = solve_cell(k, sg, &lines[*li].1, *p, *s, budget as u64);
                        use std::io::Write;
                        let mut g = out.lock().unwrap();
                        writeln!(g, "{}\t{}\t{}\t{}\t{}\t{}\t{:?}\t{}\t{:.2}", lines[*li].0, ks, p, s, rs(o.res), o.nodes, o.verified, o.wit, t.elapsed().as_secs_f64()).unwrap();
                        g.flush().unwrap();
                    });
                }
            });
        }
        // control n budget seed  : planted true configurations + random ciphertexts
        "control" => {
            let n: usize = args[2].parse().unwrap();
            let budget: f64 = args[3].parse().unwrap();
            let mut rng = Rng(args[4].parse().unwrap());
            let maxp: usize = args.get(5).map(|x| x.parse().unwrap()).unwrap_or(26);
            let mut tally: BTreeMap<String, (u64, u64)> = BTreeMap::new();
            let pos = anchor_positions();
            for _ in 0..n {
                for ks in ["III-V", "III-B", "IV-V", "IV-B"] {
                    let (kind, sg) = parse_ks(ks);
                    let mut p = 1 + rng.below(maxp as u64) as usize;
                    let mut s = rng.below(p as u64) as usize;
                    if let (Ok(fp), Ok(fs)) = (std::env::var("FIXP"), std::env::var("FIXS")) { p = fp.parse().unwrap(); s = fs.parse().unwrap(); }
                    if 24 - partition(p, s).iter().map(|g| g.len() - 1).sum::<usize>() == 24 { /* vacuous */ }
                    // plaintext: random, anchors overwritten
                    let mut pt: Vec<u8> = (0..97).map(|_| rng.below(26) as u8).collect();
                    for &(i, l) in &pos { pt[i] = l; }
                    let a = rng.perm(); // letter -> position, plaintext side
                    let b = if kind == Kind::III { a } else { rng.perm() };
                    let mut binv = [0u8; 26];
                    for l in 0..26 { binv[b[l] as usize] = l as u8; }
                    let key: Vec<u8> = (0..p).map(|_| rng.below(26) as u8).collect();
                    let ct: Vec<u8> = (0..97).map(|i| {
                        let k = key[column(i, p, s)] as i32;
                        // k = B(c) + sigma*A(p)  ->  B(c) = k - sigma*A(p)
                        let bc = (k - sg * a[pt[i] as usize] as i32).rem_euclid(26) as usize;
                        b'A' + binv[bc]
                    }).collect();
                    let o = solve_cell(kind, sg, &ct, p, s, budget as u64);
                    let e = tally.entry(format!("{} planted: solvable", ks)).or_default();
                    e.0 += (o.res == Res::Possible && o.verified == Some(true)) as u64; e.1 += 1;
                    let e = tally.entry(format!("{} planted: impossible (BAD)", ks)).or_default();
                    e.0 += (o.res == Res::Impossible) as u64; e.1 += 1;
                    let rct: Vec<u8> = (0..97).map(|_| b'A' + rng.below(26) as u8).collect();
                    let o2 = solve_cell(kind, sg, &rct, p, s, budget as u64);
                    let tag = if p <= 12 { "p<=12" } else { "p>12" };
                    let e = tally.entry(format!("{} random ct {}: impossible", ks, tag)).or_default();
                    e.0 += (o2.res == Res::Impossible) as u64; e.1 += 1;
                    let e = tally.entry(format!("{} random ct {}: undecided", ks, tag)).or_default();
                    e.0 += (o2.res == Res::Undecided) as u64; e.1 += 1;
                    if o2.res == Res::Possible && o2.verified != Some(true) { println!("VERIFY FAIL random {}", ks); }
                }
            }
            for (k, (a, b)) in tally { println!("{}: {}/{}", k, a, b); }
        }
        // list FILE budget threads : FILE lines "KS p s" solved on K4
        "list" => {
            let text = std::fs::read_to_string(&args[2]).unwrap();
            let tasks: Vec<(String, usize, usize)> = text.lines().filter(|l| !l.trim().is_empty()).map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                (f[0].to_string(), f[1].parse().unwrap(), f[2].parse().unwrap())
            }).collect();
            let budget: f64 = args[3].parse().unwrap();
            let threads: usize = args[4].parse().unwrap();
            let next = AtomicUsize::new(0);
            let out = Mutex::new(std::io::stdout());
            std::thread::scope(|sc| {
                for _ in 0..threads {
                    sc.spawn(|| loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        if i >= tasks.len() { break; }
                        let (ks, p, s) = &tasks[i];
                        let (k, sg) = parse_ks(ks);
                        let t = std::time::Instant::now();
                        let o = solve_cell(k, sg, CT.as_bytes(), *p, *s, budget as u64);
                        use std::io::Write;
                        let mut g = out.lock().unwrap();
                        writeln!(g, "K4\t{}\t{}\t{}\t{}\t{}\t{:?}\t{}\t{:.2}", ks, p, s, rs(o.res), o.nodes, o.verified, o.wit, t.elapsed().as_secs_f64()).unwrap();
                        g.flush().unwrap();
                    });
                }
            });
        }
        _ => panic!("modes: cell, texts, control, list"),
    }
}
