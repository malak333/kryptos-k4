//! Second independent exact solver for H10-03 (d): branch on column keys, propagate
//! with a signed weighted union-find. Every letter value is s*R + o of its component
//! root R (s = +-1); each root keeps a mask of allowed R values. Exact pruning:
//! cycle inconsistency, collisions of two letters on one side (constant collision
//! = conflict; R-dependent collision removes <= 2 R values), empty mask. At a leaf
//! (all multi-anchor column keys set) an exact packing search chooses each R.
//!
//! Equation per anchor: value(C-side c) = sigma * value(P-side p) + k_col,
//! sigma = +1 Vigenere/variant, -1 Beaufort (k = B(c) + A(p)).
//! QIII: one side (P and C letters share a node). QIV: two sides.
//! Key symmetry (exact): QIII-V: M->uM+t maps keys k->uk, so first key in {0,1,2,13}.
//! QIII-B: M->uM+t maps k->uk+2t, so first key in {0,1}. QIV (either sign):
//! C->C+t shifts every key by t, so first key = 0; then units give second key in {0,1,2,13}.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const CT: &str = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
const MAXN: usize = 52;
const ALL: u32 = (1 << 26) - 1;

fn anchor_positions() -> Vec<(usize, u8)> {
    let mut v = Vec::new();
    for (start, w) in [(21usize, "EASTNORTHEAST"), (63usize, "BERLINCLOCK")] {
        for (j, b) in w.bytes().enumerate() { v.push((start + j, b - b'A')); }
    }
    v
}
fn column(i: usize, p: usize, s: usize) -> usize { if i < 63 { i % p } else { (i + s) % p } }
fn partition(p: usize, s: usize) -> Vec<Vec<usize>> {
    let pos = anchor_positions();
    let mut m: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, (i, _)) in pos.iter().enumerate() { m.entry(column(*i, p, s)).or_default().push(idx); }
    let mut g: Vec<Vec<usize>> = m.into_values().filter(|g| g.len() >= 2).collect();
    g.sort();
    g
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind { III, IV }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Res { Possible, Impossible, Undecided }

#[derive(Clone)]
struct St {
    parent: [u8; MAXN],
    sign: [i8; MAXN],
    off: [u8; MAXN],
    allowed: [u32; MAXN],
    size: [u8; MAXN],
}

struct Prob {
    n: usize,
    side: Vec<u8>,
    cols: Vec<Vec<(usize, usize)>>, // per multi-anchor column: (c node, p node)
    sigma: i32,
    kind: Kind,
    lnode: [[usize; 26]; 2],
}

fn md(x: i32) -> u8 { x.rem_euclid(26) as u8 }

/// R values with (a*R) == b mod 26 for a in {+-2}
fn solve2(a: i32, b: i32) -> u32 {
    let mut m = 0;
    for r in 0..26 { if md(a * r - b) == 0 { m |= 1 << r; } }
    m
}
/// transform a mask on Ra into a mask on Rb where Ra = s*Rb + o
fn pull(mask: u32, s: i32, o: i32) -> u32 {
    let mut m = 0;
    for rb in 0..26 { if mask & (1 << md(s * rb + o)) != 0 { m |= 1 << rb; } }
    m
}

impl Prob {
    fn find(&self, st: &St, mut x: usize) -> (usize, i32, i32) {
        // value(x) = s*R + o
        let (mut s, mut o) = (1i32, 0i32);
        while st.parent[x] as usize != x {
            // value(x) = sign*value(par) + off ; value(par) = s'*R + o'
            // accumulate: current value(orig) = s*value(x) + o
            o = (o + s * st.off[x] as i32).rem_euclid(26);
            s *= st.sign[x] as i32;
            x = st.parent[x] as usize;
        }
        (x, s, o)
    }
    /// impose value(a) = sg*value(b) + d
    fn relate(&self, st: &mut St, a: usize, b: usize, sg: i32, d: i32) -> bool {
        let (ra, sa, oa) = self.find(st, a);
        let (rb, sb, ob) = self.find(st, b);
        if ra == rb {
            // sa R + oa = sg (sb R + ob) + d
            let coef = sa - sg * sb;
            let rhs = sg * ob + d - oa;
            if coef == 0 { return md(rhs) == 0; }
            st.allowed[ra] &= solve2(coef, rhs);
            return st.allowed[ra] != 0;
        }
        // attach smaller root under larger
        let (child, root, s, o) = if st.size[ra] <= st.size[rb] {
            // Ra = sa*(sg sb Rb + sg ob + d - oa)
            (ra, rb, sa * sg * sb, sa * (sg * ob + d - oa))
        } else {
            // b side: sg(sb Rb + ob) = sa Ra + oa - d  -> Rb = sb*sg*(sa Ra + oa - d - sg ob)
            (rb, ra, sb * sg * sa, sb * sg * (oa - d - sg * ob))
        };
        // members of both components before merge, relative to root frame after merge
        let mut cm: Vec<(usize, i32, i32)> = Vec::new();
        let mut rm: Vec<(usize, i32, i32)> = Vec::new();
        for x in 0..self.n {
            let (r, sx, ox) = self.find(st, x);
            if r == child {
                // value(x) = sx*Rchild + ox = sx*(s Rroot + o) + ox
                cm.push((x, sx * s, (sx * o + ox).rem_euclid(26)));
            } else if r == root { rm.push((x, sx, ox)); }
        }
        let mut allowed = st.allowed[root] & pull(st.allowed[child], s, o);
        for &(x, sx, ox) in &cm {
            for &(y, sy, oy) in &rm {
                if self.side[x] != self.side[y] { continue; }
                if sx == sy {
                    if md(ox - oy) == 0 { return false; }
                } else {
                    // sx R + ox = sy R + oy -> (sx - sy) R = oy - ox ; exclude
                    allowed &= !solve2(sx - sy, oy - ox);
                }
            }
        }
        if allowed == 0 { return false; }
        st.parent[child] = root as u8;
        st.sign[child] = s as i8;
        st.off[child] = md(o);
        st.allowed[root] = allowed;
        st.size[root] += st.size[child];
        true
    }
    fn apply_key(&self, st: &mut St, col: usize, k: u8) -> bool {
        for &(c, p) in &self.cols[col] {
            if !self.relate(st, c, p, self.sigma, k as i32) { return false; }
        }
        true
    }
    /// exact packing: choose R for each component, all values distinct per side.
    fn pack(&self, st: &St, fix_first: bool) -> Option<Vec<u8>> {
        let mut comps: BTreeMap<usize, Vec<(usize, i32, i32)>> = BTreeMap::new();
        for x in 0..self.n { let (r, s, o) = self.find(st, x); comps.entry(r).or_default().push((x, s, o)); }
        let mut list: Vec<(usize, Vec<(usize, i32, i32)>)> = comps.into_iter().collect();
        list.sort_by_key(|(_, m)| std::cmp::Reverse(m.len()));
        let mut used = [0u32; 2];
        let mut choice = vec![0u8; list.len()];
        fn rec(pr: &Prob, st: &St, list: &[(usize, Vec<(usize, i32, i32)>)], i: usize, used: &mut [u32; 2], choice: &mut Vec<u8>, fix_first: bool) -> bool {
            if i == list.len() { return true; }
            let (root, mem) = &list[i];
            for r in 0..26i32 {
                if st.allowed[*root] & (1 << r) == 0 { continue; }
                if fix_first && i == 0 && r != 0 { continue; }
                let mut add = [0u32; 2];
                let mut ok = true;
                for &(x, s, o) in mem {
                    let v = md(s * r + o);
                    let sd = pr.side[x] as usize;
                    if (used[sd] | add[sd]) & (1 << v) != 0 { ok = false; break; }
                    add[sd] |= 1 << v;
                }
                if !ok { continue; }
                used[0] |= add[0]; used[1] |= add[1];
                choice[i] = r as u8;
                if rec(pr, st, list, i + 1, used, choice, fix_first) { return true; }
                used[0] &= !add[0]; used[1] &= !add[1];
            }
            false
        }
        if !rec(self, st, &list, 0, &mut used, &mut choice, fix_first) { return None; }
        let mut val = vec![0u8; self.n];
        for (i, (_, mem)) in list.iter().enumerate() {
            for &(x, s, o) in mem { val[x] = md(s * choice[i] as i32 + o); }
        }
        Some(val)
    }
}

struct Search<'a> { pr: &'a Prob, order: Vec<usize>, nodes: u64, budget: u64, found: Option<Vec<u8>>, leaves: u64, fc: bool, assigned: Vec<bool> }

impl<'a> Search<'a> {
    fn dfs(&mut self, st: &St, depth: usize) -> Res {
        if depth == self.order.len() {
            self.leaves += 1;
            // packing symmetry: with sigma=+1 every relation is a difference, so a global
            // shift of all R keeps every key (QIII-V: M+t; QIV-V: P+t and C+t together).
            let fix = self.pr.sigma == 1;
            if let Some(v) = self.pr.pack(st, fix) { self.found = Some(v); return Res::Possible; }
            return Res::Impossible;
        }
        if self.fc { return self.dfs_fc(st, depth); }
        let col = self.order[depth];
        let vals: Vec<u8> = match (self.pr.kind, self.pr.sigma, depth) {
            (Kind::III, 1, 0) => vec![0, 1, 2, 13],
            (Kind::III, -1, 0) => vec![0, 1],
            (Kind::IV, _, 0) => vec![0],
            (Kind::IV, _, 1) => vec![0, 1, 2, 13],
            _ => (0..26).collect(),
        };
        for k in vals {
            self.nodes += 1;
            if self.nodes > self.budget { return Res::Undecided; }
            let mut st2 = st.clone();
            if self.pr.apply_key(&mut st2, col, k) {
                match self.dfs(&st2, depth + 1) {
                    Res::Impossible => {}
                    r => return r,
                }
            }
        }
        Res::Impossible
    }
}

impl<'a> Search<'a> {
    /// Forward checking with dynamic ordering: at every node, test every value of every
    /// unassigned column; a column with no consistent value is a dead end; branch on the
    /// column with the fewest consistent values. Exact (only sound pruning is used).
    fn dfs_fc(&mut self, st: &St, depth: usize) -> Res {
        let ncol = self.pr.cols.len();
        if depth == ncol {
            self.leaves += 1;
            let fix = self.pr.sigma == 1;
            if let Some(v) = self.pr.pack(st, fix) { self.found = Some(v); return Res::Possible; }
            return Res::Impossible;
        }
        let mut best: Option<(usize, Vec<(u8, St)>)> = None;
        for c in 0..ncol {
            if self.assigned[c] { continue; }
            let mut ok = Vec::new();
            for k in 0..26u8 {
                let mut st2 = st.clone();
                if self.pr.apply_key(&mut st2, c, k) { ok.push((k, st2)); }
            }
            if ok.is_empty() { return Res::Impossible; }
            if best.as_ref().map_or(true, |b| ok.len() < b.1.len()) { best = Some((c, ok)); }
        }
        let (col, opts) = best.unwrap();
        let allowed: Vec<u8> = match (self.pr.kind, self.pr.sigma, depth) {
            (Kind::III, 1, 0) => vec![0, 1, 2, 13],
            (Kind::III, -1, 0) => vec![0, 1],
            (Kind::IV, _, 0) => vec![0],
            (Kind::IV, _, 1) => vec![0, 1, 2, 13],
            _ => (0..26).collect(),
        };
        self.assigned[col] = true;
        for (k, st2) in opts {
            if !allowed.contains(&k) { continue; }
            self.nodes += 1;
            if self.nodes > self.budget { self.assigned[col] = false; return Res::Undecided; }
            match self.dfs_fc(&st2, depth + 1) {
                Res::Impossible => {}
                r => { self.assigned[col] = false; return r; }
            }
        }
        self.assigned[col] = false;
        Res::Impossible
    }
}

fn parse_ks(s: &str) -> (Kind, i32) {
    match s { "III-V" => (Kind::III, 1), "III-B" => (Kind::III, -1), "IV-V" => (Kind::IV, 1), "IV-B" => (Kind::IV, -1), _ => panic!() }
}

struct Out { res: Res, nodes: u64, leaves: u64, verified: Option<bool>, wit: String }

fn solve_cell(ks: &str, ct: &[u8], p: usize, s: usize, budget: u64) -> Out {
    let (kind, sigma) = parse_ks(ks);
    let pos = anchor_positions();
    let anc: Vec<(usize, u8, u8)> = pos.iter().map(|&(i, l)| (i, l, ct[i] - b'A')).collect();
    let groups = partition(p, s);
    let mut lnode = [[usize::MAX; 26]; 2];
    let mut side = Vec::new();
    let mut cols = Vec::new();
    for g in &groups {
        let mut eqs = Vec::new();
        for &j in g {
            let (_, pl, cl) = anc[j];
            let cs = if kind == Kind::III { 0 } else { 1 };
            if lnode[0][pl as usize] == usize::MAX { lnode[0][pl as usize] = side.len(); side.push(0u8); }
            if lnode[cs][cl as usize] == usize::MAX { lnode[cs][cl as usize] = side.len(); side.push(cs as u8); }
            eqs.push((lnode[cs][cl as usize], lnode[0][pl as usize]));
        }
        cols.push(eqs);
    }
    let n = side.len();
    assert!(n <= MAXN);
    let pr = Prob { n, side, cols, sigma, kind, lnode };
    // static greedy column order: most anchors first, then most overlap with letters seen
    let mut order = Vec::new();
    let mut seen = vec![false; n];
    let mut left: Vec<usize> = (0..pr.cols.len()).collect();
    while !left.is_empty() {
        let best = *left.iter().max_by_key(|&&c| {
            let ov = pr.cols[c].iter().map(|&(a, b)| seen[a] as usize + seen[b] as usize).sum::<usize>();
            (ov, pr.cols[c].len(), usize::MAX - c)
        }).unwrap();
        for &(a, b) in &pr.cols[best] { seen[a] = true; seen[b] = true; }
        order.push(best);
        left.retain(|&c| c != best);
    }
    let mut st = St { parent: [0; MAXN], sign: [1; MAXN], off: [0; MAXN], allowed: [ALL; MAXN], size: [1; MAXN] };
    for x in 0..MAXN { st.parent[x] = x as u8; }
    let fc = std::env::var("FC").map_or(false, |v| v == "1");
    let ncol = pr.cols.len();
    let mut se = Search { pr: &pr, order, nodes: 0, budget, found: None, leaves: 0, fc, assigned: vec![false; ncol] };
    let res = se.dfs(&st, 0);
    let (verified, wit) = if let Some(val) = &se.found {
        // complete alphabets and re-check all 24 anchors
        let nsides = if kind == Kind::III { 1 } else { 2 };
        let mut alph = [[255u8; 26]; 2];
        let mut okb = true;
        for sd in 0..nsides {
            let mut used = [false; 26];
            for l in 0..26 { let x = pr.lnode[sd][l]; if x != usize::MAX { if used[val[x] as usize] { okb = false; } used[val[x] as usize] = true; alph[sd][l] = val[x]; } }
            let mut free = (0..26u8).filter(|v| !used[*v as usize]);
            for l in 0..26 { if alph[sd][l] == 255 { alph[sd][l] = free.next().unwrap(); } }
        }
        if kind == Kind::III { alph[1] = alph[0]; }
        let mut keys: BTreeMap<usize, u8> = BTreeMap::new();
        for &(i, pl, cl) in &anc {
            // k = B(c) - sigma*A(p)
            let k = md(alph[1][cl as usize] as i32 - sigma * alph[0][pl as usize] as i32);
            if *keys.entry(column(i, p, s)).or_insert(k) != k { okb = false; }
        }
        let show = |a: &[u8; 26]| { let mut o = [b'?'; 26]; for l in 0..26 { o[a[l] as usize] = b'A' + l as u8; } String::from_utf8(o.to_vec()).unwrap() };
        (Some(okb), format!("{}/{}", show(&alph[0]), show(&alph[1])))
    } else { (None, String::new()) };
    Out { res, nodes: se.nodes, leaves: se.leaves, verified, wit }
}

fn rs(r: Res) -> &'static str { match r { Res::Possible => "solvable", Res::Impossible => "impossible", Res::Undecided => "undecided" } }

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15); let mut z = self.0; z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9); z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB); z ^ (z >> 31) }
    fn below(&mut self, n: u64) -> u64 { self.next() % n }
    fn perm(&mut self) -> [u8; 26] { let mut a = [0u8; 26]; for i in 0..26 { a[i] = i as u8; } for i in (1..26).rev() { let j = self.below(i as u64 + 1) as usize; a.swap(i, j); } a }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args[1].as_str() {
        // list FILE budget threads [textsfile]: FILE lines "KS p s"; if textsfile given, every text line "label CT" x every task
        "list" => {
            let text = std::fs::read_to_string(&args[2]).unwrap();
            let tasks0: Vec<(String, usize, usize)> = text.lines().filter(|l| !l.trim().is_empty()).map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect(); (f[0].to_string(), f[1].parse().unwrap(), f[2].parse().unwrap()) }).collect();
            let budget: f64 = args[3].parse().unwrap();
            let threads: usize = args[4].parse().unwrap();
            let texts: Vec<(String, Vec<u8>)> = match args.get(5) {
                Some(f) => std::fs::read_to_string(f).unwrap().lines().filter(|l| !l.trim().is_empty()).map(|l| { let mut it = l.split_whitespace(); (it.next().unwrap().to_string(), it.next().unwrap().as_bytes().to_vec()) }).collect(),
                None => vec![("K4".to_string(), CT.as_bytes().to_vec())],
            };
            let mut tasks = Vec::new();
            for ti in 0..texts.len() { for t in &tasks0 { tasks.push((ti, t.clone())); } }
            let next = AtomicUsize::new(0);
            let out = Mutex::new(std::io::stdout());
            std::thread::scope(|sc| {
                for _ in 0..threads {
                    sc.spawn(|| loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        if i >= tasks.len() { break; }
                        let (ti, (ks, p, s)) = &tasks[i];
                        let t = std::time::Instant::now();
                        let o = solve_cell(ks, &texts[*ti].1, *p, *s, budget as u64);
                        use std::io::Write;
                        let mut g = out.lock().unwrap();
                        writeln!(g, "{}\t{}\t{}\t{}\t{}\t{}\t{:?}\t{}\t{:.2}\tleaves={}", texts[*ti].0, ks, p, s, rs(o.res), o.nodes, o.verified, o.wit, t.elapsed().as_secs_f64(), o.leaves).unwrap();
                        g.flush().unwrap();
                    });
                }
            });
        }
        // control n budget seed maxp
        "control" => {
            let n: usize = args[2].parse().unwrap();
            let budget: f64 = args[3].parse().unwrap();
            let mut rng = Rng(args[4].parse().unwrap());
            let maxp: usize = args[5].parse().unwrap();
            let pos = anchor_positions();
            let mut tally: BTreeMap<String, (u64, u64)> = BTreeMap::new();
            for _ in 0..n {
                for ks in ["III-V", "III-B", "IV-V", "IV-B"] {
                    let (kind, sg) = parse_ks(ks);
                    let mut p = 1 + rng.below(maxp as u64) as usize;
                    let mut s = rng.below(p as u64) as usize;
                    if let (Ok(fp), Ok(fs)) = (std::env::var("FIXP"), std::env::var("FIXS")) { p = fp.parse().unwrap(); s = fs.parse().unwrap(); }
                    let mut pt: Vec<u8> = (0..97).map(|_| rng.below(26) as u8).collect();
                    for &(i, l) in &pos { pt[i] = l; }
                    let a = rng.perm();
                    let b = if kind == Kind::III { a } else { rng.perm() };
                    let mut binv = [0u8; 26];
                    for l in 0..26 { binv[b[l] as usize] = l as u8; }
                    let key: Vec<u8> = (0..p).map(|_| rng.below(26) as u8).collect();
                    // B(c) = k + sigma*A(p)
                    let ct: Vec<u8> = (0..97).map(|i| b'A' + binv[md(key[column(i, p, s)] as i32 + sg * a[pt[i] as usize] as i32) as usize]).collect();
                    let o = solve_cell(ks, &ct, p, s, budget as u64);
                    if !(o.res == Res::Possible && o.verified == Some(true)) { println!("PLANTED-NOT-ACCEPTED {} p={} s={} res={:?} verified={:?} nodes={}", ks, p, s, o.res, o.verified, o.nodes); }
                    let e = tally.entry(format!("{} planted solvable+verified", ks)).or_default(); e.0 += (o.res == Res::Possible && o.verified == Some(true)) as u64; e.1 += 1;
                    let e = tally.entry(format!("{} planted impossible (BAD)", ks)).or_default(); e.0 += (o.res == Res::Impossible) as u64; e.1 += 1;
                    let rct: Vec<u8> = (0..97).map(|_| b'A' + rng.below(26) as u8).collect();
                    let o2 = solve_cell(ks, &rct, p, s, budget as u64);
                    let tag = if p <= 12 { "p<=12" } else { "p>12" };
                    let e = tally.entry(format!("{} random-ct {} impossible", ks, tag)).or_default(); e.0 += (o2.res == Res::Impossible) as u64; e.1 += 1;
                    let e = tally.entry(format!("{} random-ct {} undecided", ks, tag)).or_default(); e.0 += (o2.res == Res::Undecided) as u64; e.1 += 1;
                    if o2.res == Res::Possible && o2.verified != Some(true) { println!("VERIFY FAIL {}", ks); }
                }
            }
            for (k, (a, b)) in tally { println!("{}: {}/{}", k, a, b); }
        }
        _ => panic!(),
    }
}
