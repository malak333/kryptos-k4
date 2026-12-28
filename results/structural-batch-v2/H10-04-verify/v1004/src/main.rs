//! Independent verifier for H10-04 (structural batch v2).
//! Written from the preregistration text only. Generic exact CSP over Z26 with
//! one unknown injective alphabet X (letters -> 0..25), equations
//!   c_idx + sp * p_idx + sk * k_idx == 0 (mod 26)
//! where Vigenere c = p + k  -> (sp, sk) = (-1, -1)
//!       Beaufort c = k - p  -> (sp, sk) = (+1, -1)
//!       Variant  c = p - k  -> (sp, sk) = (-1, +1)
//! Each of c_idx, p_idx, k_idx is S(letter) (known) or X(letter) (unknown).

mod crt;
use std::env;
use std::io::Write;

const CT: &str = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
const N: usize = 97;
const FULL: u32 = (1u32 << 26) - 1;

fn anchors() -> Vec<(usize, u8)> {
    let mut v = Vec::new();
    for (j, b) in "EASTNORTHEAST".bytes().enumerate() {
        v.push((21 + j, b - b'A'));
    }
    for (j, b) in "BERLINCLOCK".bytes().enumerate() {
        v.push((63 + j, b - b'A'));
    }
    v
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Sign {
    Vig,
    Beau,
    Var,
}
const SIGNS: [Sign; 3] = [Sign::Vig, Sign::Beau, Sign::Var];
impl Sign {
    fn coefs(self) -> (i64, i64) {
        match self {
            Sign::Vig => (-1, -1),
            Sign::Beau => (1, -1),
            Sign::Var => (-1, 1),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Sign::Vig => "vigenere",
            Sign::Beau => "beaufort",
            Sign::Var => "variant-beaufort",
        }
    }
    // independent tableau semantics (not via coefs) for encryption
    fn enc(self, p: u8, k: u8) -> u8 {
        let (p, k) = (p as i64, k as i64);
        (match self {
            Sign::Vig => p + k,
            Sign::Beau => k - p,
            Sign::Var => p - k,
        })
        .rem_euclid(26) as u8
    }
    fn dec(self, c: u8, k: u8) -> u8 {
        let (c, k) = (c as i64, k as i64);
        (match self {
            Sign::Vig => c - k,
            Sign::Beau => k - c,
            Sign::Var => c + k,
        })
        .rem_euclid(26) as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Cell {
    A,
    B,
    C,
    D,
    EA,
    EB,
    EC,
}
const CELLS: [Cell; 7] = [Cell::A, Cell::B, Cell::C, Cell::D, Cell::EA, Cell::EB, Cell::EC];
impl Cell {
    /// (cipher side unknown, plain side unknown, key side unknown, plaintext-autokey)
    fn roles(self) -> (bool, bool, bool, bool) {
        match self {
            Cell::A => (false, false, true, false),
            Cell::B => (false, true, false, false),
            Cell::C => (true, false, true, false),
            Cell::D => (true, true, true, false),
            Cell::EA => (false, false, true, true),
            Cell::EB => (false, true, false, true),
            Cell::EC => (true, false, true, true),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Cell::A => "a",
            Cell::B => "b",
            Cell::C => "c",
            Cell::D => "d",
            Cell::EA => "e-a",
            Cell::EB => "e-b",
            Cell::EC => "e-c",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Eq {
    pub vars: Vec<(usize, i64)>,
    pub cst: i64,
}

/// Build equations; returns None if a variable-free equation fails.
fn build(ct: &[u8], anc: &[(usize, u8)], cell: Cell, sign: Sign, lag: usize) -> (Option<Vec<Eq>>, usize) {
    let (cu, pu, ku, ptauto) = cell.roles();
    let (sp, sk) = sign.coefs();
    let mut ptmap = [None; N];
    for &(i, p) in anc {
        ptmap[i] = Some(p);
    }
    let mut eqs = Vec::new();
    let mut checks = 0;
    let mut bad = false;
    for &(i, p) in anc {
        if i < lag {
            continue;
        }
        let kl = if ptauto {
            match ptmap[i - lag] {
                Some(x) => x,
                None => continue,
            }
        } else {
            ct[i - lag]
        };
        checks += 1;
        let mut coef = [0i64; 26];
        let mut cst = 0i64;
        let terms = [(ct[i], 1i64, cu), (p, sp, pu), (kl, sk, ku)];
        for (letter, a, unk) in terms {
            if unk {
                coef[letter as usize] += a;
            } else {
                cst += a * letter as i64;
            }
        }
        let vars: Vec<(usize, i64)> = (0..26)
            .filter(|&l| coef[l].rem_euclid(26) != 0)
            .map(|l| (l, coef[l].rem_euclid(26)))
            .collect();
        let cst = cst.rem_euclid(26);
        if vars.is_empty() {
            if cst != 0 {
                bad = true;
            }
            continue;
        }
        eqs.push(Eq { vars, cst });
    }
    if bad { (None, checks) } else { (Some(eqs), checks) }
}

fn rot(m: u32, s: u32) -> u32 {
    let s = s % 26;
    if s == 0 {
        m
    } else {
        ((m << s) | (m >> (26 - s))) & FULL
    }
}
fn scale(m: u32, a: i64) -> u32 {
    let mut out = 0;
    let mut mm = m;
    while mm != 0 {
        let y = mm.trailing_zeros() as i64;
        mm &= mm - 1;
        out |= 1 << ((a * y).rem_euclid(26));
    }
    out
}
fn sumset(a: u32, b: u32) -> u32 {
    let mut out = 0;
    let mut aa = a;
    while aa != 0 {
        let s = aa.trailing_zeros();
        aa &= aa - 1;
        out |= rot(b, s);
    }
    out
}

struct Solver<'a> {
    eqs: &'a [Eq],
    nodes: u64,
    budget: u64,
    involved: Vec<usize>,
}

enum Res {
    Sol([u8; 26]),
    Imp,
    Und,
}

impl<'a> Solver<'a> {
    fn propagate(&self, d: &mut [u32; 26]) -> bool {
        loop {
            let mut changed = false;
            for e in self.eqs {
                let m = e.vars.len();
                for j in 0..m {
                    let (v, a) = e.vars[j];
                    // sumset of other terms
                    let mut s: u32 = 1; // {0}
                    for (t, &(w, b)) in e.vars.iter().enumerate() {
                        if t != j {
                            s = sumset(s, scale(d[w], b));
                        }
                    }
                    // need a*x + other + cst == 0  -> a*x == -(other+cst)
                    let mut nd = 0u32;
                    let mut dd = d[v];
                    while dd != 0 {
                        let x = dd.trailing_zeros() as i64;
                        dd &= dd - 1;
                        let need = (-(a * x) - e.cst).rem_euclid(26) as u32;
                        if s >> need & 1 == 1 {
                            nd |= 1 << x;
                        }
                    }
                    if nd != d[v] {
                        d[v] = nd;
                        changed = true;
                        if nd == 0 {
                            return false;
                        }
                    }
                }
            }
            // alldiff over involved: singletons
            for &v in &self.involved {
                if d[v].count_ones() == 1 {
                    for &w in &self.involved {
                        if w != v && d[w] & d[v] != 0 {
                            d[w] &= !d[v];
                            changed = true;
                            if d[w] == 0 {
                                return false;
                            }
                        }
                    }
                }
            }
            if !changed {
                // Hall check: a matching must saturate all involved variables
                return matching_ok(&self.involved, d);
            }
        }
    }
    fn search(&mut self, mut d: [u32; 26]) -> Res {
        self.nodes += 1;
        if self.nodes > self.budget {
            return Res::Und;
        }
        if !self.propagate(&mut d) {
            return Res::Imp;
        }
        let mut best = None;
        let mut bs = 99;
        for &v in &self.involved {
            let c = d[v].count_ones();
            if c > 1 && c < bs {
                bs = c;
                best = Some(v);
            }
        }
        match best {
            None => {
                let mut sol = [255u8; 26];
                for &v in &self.involved {
                    sol[v] = d[v].trailing_zeros() as u8;
                }
                Res::Sol(sol)
            }
            Some(v) => {
                let mut dd = d[v];
                let mut und = false;
                while dd != 0 {
                    let x = dd.trailing_zeros();
                    dd &= dd - 1;
                    let mut nd = d;
                    nd[v] = 1 << x;
                    match self.search(nd) {
                        Res::Sol(s) => return Res::Sol(s),
                        Res::Und => {
                            und = true;
                            break;
                        }
                        Res::Imp => {}
                    }
                }
                if und { Res::Und } else { Res::Imp }
            }
        }
    }
}

fn verify_sol(eqs: &[Eq], sol: &[u8; 26]) -> bool {
    for e in eqs {
        let s: i64 = e.vars.iter().map(|&(v, a)| a * sol[v] as i64).sum::<i64>() + e.cst;
        if s.rem_euclid(26) != 0 {
            return false;
        }
    }
    let mut seen = 0u32;
    for e in eqs {
        for &(v, _) in &e.vars {
            let _ = v;
        }
    }
    let mut inv: Vec<usize> = eqs.iter().flat_map(|e| e.vars.iter().map(|x| x.0)).collect();
    inv.sort();
    inv.dedup();
    for v in inv {
        if seen >> sol[v] & 1 == 1 {
            return false;
        }
        seen |= 1 << sol[v];
    }
    true
}

/// Complete a partial alphabet to a full bijection.
fn complete(sol: &[u8; 26]) -> [u8; 26] {
    let mut x = *sol;
    let mut used = [false; 26];
    for &v in x.iter() {
        if v != 255 {
            used[v as usize] = true;
        }
    }
    let mut free = (0..26u8).filter(|&v| !used[v as usize]);
    for l in 0..26 {
        if x[l] == 255 {
            x[l] = free.next().unwrap();
        }
    }
    x
}

/// Independent forward encryption for a cell.  x: letter -> index (the unknown
/// alphabet); identity used for standard sides.
fn encrypt(cell: Cell, sign: Sign, x: &[u8; 26], pt: &[u8], primer: &[u8], lag: usize) -> Vec<u8> {
    let (cu, pu, ku, ptauto) = cell.roles();
    let id: [u8; 26] = core::array::from_fn(|i| i as u8);
    let pa = if pu { *x } else { id };
    let ka = if ku { *x } else { id };
    let ca = if cu { *x } else { id };
    let mut cinv = [0u8; 26];
    for l in 0..26 {
        cinv[ca[l] as usize] = l as u8;
    }
    let mut ct = vec![0u8; pt.len()];
    for i in 0..pt.len() {
        let kl = if i < lag {
            primer[i]
        } else if ptauto {
            pt[i - lag]
        } else {
            ct[i - lag]
        };
        let cidx = sign.enc(pa[pt[i] as usize], ka[kl as usize]);
        ct[i] = cinv[cidx as usize];
    }
    ct
}

/// For cells a-d: build a full 97-letter plaintext + primer consistent with
/// the witness, re-encrypt, confirm ciphertext and anchors reproduce.
fn end_to_end(cell: Cell, sign: Sign, sol: &[u8; 26], ct: &[u8], anc: &[(usize, u8)], lag: usize) -> bool {
    let x = complete(sol);
    let (cu, pu, ku, _) = cell.roles();
    let id: [u8; 26] = core::array::from_fn(|i| i as u8);
    let pa = if pu { x } else { id };
    let ka = if ku { x } else { id };
    let ca = if cu { x } else { id };
    let mut pinv = [0u8; 26];
    let mut kinv = [0u8; 26];
    for l in 0..26 {
        pinv[pa[l] as usize] = l as u8;
        kinv[ka[l] as usize] = l as u8;
    }
    let mut ptmap = [None; N];
    for &(i, p) in anc {
        ptmap[i] = Some(p);
    }
    let l = lag.min(N);
    let mut primer = vec![0u8; l];
    let mut pt = vec![0u8; N];
    for i in 0..N {
        let kidx = if i < lag {
            match ptmap[i] {
                // choose primer so the anchor holds: need enc(pa[p], k) == ca[c]
                Some(p) => {
                    let k = (0..26u8).find(|&k| sign.enc(pa[p as usize], k) == ca[ct[i] as usize]).unwrap();
                    primer[i] = kinv[k as usize];
                    k
                }
                None => {
                    primer[i] = 0;
                    ka[0]
                }
            }
        } else {
            ka[ct[i - lag] as usize]
        };
        pt[i] = pinv[sign.dec(ca[ct[i] as usize], kidx) as usize];
    }
    let re = encrypt(cell, sign, &x, &pt, &primer, lag);
    re == ct && anc.iter().all(|&(i, p)| pt[i] == p)
}

fn matching_ok(vars: &[usize], d: &[u32; 26]) -> bool {
    let mut owner = [usize::MAX; 26]; // value -> var index
    fn aug(v: usize, vars: &[usize], d: &[u32; 26], owner: &mut [usize; 26], seen: &mut u32) -> bool {
        let mut m = d[vars[v]] & !*seen;
        while m != 0 {
            let x = m.trailing_zeros() as usize;
            m &= m - 1;
            *seen |= 1 << x;
            if owner[x] == usize::MAX || aug(owner[x], vars, d, owner, seen) {
                owner[x] = v;
                return true;
            }
        }
        false
    }
    for v in 0..vars.len() {
        let mut seen = 0u32;
        if !aug(v, vars, d, &mut owner, &mut seen) {
            return false;
        }
    }
    true
}

pub static SYMMETRY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

fn solve(eqs: &[Eq], budget: u64) -> (Res, u64) {
    let mut inv: Vec<usize> = eqs.iter().flat_map(|e| e.vars.iter().map(|x| x.0)).collect();
    inv.sort();
    inv.dedup();
    if inv.is_empty() {
        return (Res::Sol([255u8; 26]), 0);
    }
    let mut s = Solver { eqs, nodes: 0, budget, involved: inv };
    let mut d = [0u32; 26];
    for &v in &s.involved {
        d[v] = FULL;
    }
    if SYMMETRY.load(std::sync::atomic::Ordering::Relaxed) {
        // most frequent variable
        let mut deg = [0usize; 26];
        for e in eqs {
            for &(v, _) in &e.vars {
                deg[v] += 1;
            }
        }
        let v0 = *s.involved.iter().max_by_key(|&&v| deg[v]).unwrap();
        let translation = eqs.iter().all(|e| e.vars.iter().map(|x| x.1).sum::<i64>().rem_euclid(26) == 0);
        let scaling = eqs.iter().all(|e| e.cst == 0);
        if translation {
            // X -> X + t maps solutions to solutions (alldiff preserved)
            d[v0] = 1;
        } else if scaling {
            // X -> u X for units u; orbit representatives 0, 1, 2, 13
            d[v0] = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 13);
        }
    }
    let r = s.search(d);
    (r, s.nodes)
}

/// 0 = impossible, 1 = solvable, 2 = undecided ; also checks and nodes
fn decide(ct: &[u8], anc: &[(usize, u8)], cell: Cell, sign: Sign, lag: usize, budget: u64, e2e: bool) -> (u8, usize, u64) {
    let (eqs, checks) = build(ct, anc, cell, sign, lag);
    let Some(eqs) = eqs else { return (0, checks, 0) };
    let use_crt = match env::var("SOLVER").as_deref() {
        Ok("crt") => true,
        Ok("generic") => false,
        _ => cell == Cell::D,
    };
    let (r, nodes) = if use_crt {
        let (r, n) = crt::solve_crt(&eqs, budget, SYMMETRY.load(std::sync::atomic::Ordering::Relaxed));
        (match r { crt::CrtRes::Sol(s) => Res::Sol(s), crt::CrtRes::Imp => Res::Imp, crt::CrtRes::Und => Res::Und }, n)
    } else {
        solve(&eqs, budget)
    };
    match r {
        Res::Imp => (0, checks, nodes),
        Res::Und => (2, checks, nodes),
        Res::Sol(s) => {
            assert!(verify_sol(&eqs, &s), "witness fails verification");
            if e2e && !cell.roles().3 {
                assert!(end_to_end(cell, sign, &s, ct, anc, lag), "end-to-end fails {:?} {:?} {}", cell, sign, lag);
            }
            (1, checks, nodes)
        }
    }
}

// --- RNG (splitmix64), independent of the analyst's ChaCha8 ---
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            v.swap(i, j);
        }
    }
    fn perm26(&mut self) -> [u8; 26] {
        let mut a: [u8; 26] = core::array::from_fn(|i| i as u8);
        self.shuffle(&mut a);
        a
    }
}

fn k4() -> Vec<u8> {
    CT.bytes().map(|b| b - b'A').collect()
}
static FILE_SHUFFLES: std::sync::OnceLock<Option<Vec<Vec<u8>>>> = std::sync::OnceLock::new();
fn file_shuffles() -> &'static Option<Vec<Vec<u8>>> {
    FILE_SHUFFLES.get_or_init(|| {
        let f = env::var("SHUFFLE_FILE").ok()?;
        let s = std::fs::read_to_string(f).unwrap();
        let mut out = Vec::new();
        for part in s.split("\"ciphertext\"").skip(1) {
            let q = part.find('"').unwrap();
            let rest = &part[q + 1..];
            let e = rest.find('"').unwrap();
            out.push(rest[..e].bytes().map(|b| b - b'A').collect::<Vec<u8>>());
        }
        Some(out)
    })
}
fn shuffled(seed: u64) -> Vec<u8> {
    if let Some(v) = file_shuffles() {
        // seeds listed in file order 1..=n
        let c = v[(seed - 1) as usize].clone();
        assert_eq!(c.len(), N);
        return c;
    }
    let mut c = k4();
    let mut r = Rng(seed.wrapping_mul(0x1000193) ^ 0x4B34);
    r.shuffle(&mut c);
    c
}

fn cmd_control() {
    let anc0 = anchors();
    let positions: Vec<usize> = anc0.iter().map(|a| a.0).collect();
    let mut rng = Rng(20261228);
    for cell in CELLS {
        for sign in SIGNS {
            let mut acc = 0;
            let mut rej = 0;
            let mut und = 0;
            let mut trials = 0;
            let mut rej_full = 0; // rejection of random ct at lags 1..21 (all anchors checked)
            let mut tot_full = 0;
            while trials < 100 {
                let lag = 1 + rng.below(96) as usize;
                // need >=2 checks
                let dummy: Vec<(usize, u8)> = positions.iter().map(|&p| (p, 0)).collect();
                let (_, checks) = build(&vec![0; N], &dummy, cell, sign, lag);
                if checks < 2 {
                    continue;
                }
                trials += 1;
                let x = rng.perm26();
                let pt: Vec<u8> = (0..N).map(|_| rng.below(26) as u8).collect();
                let primer: Vec<u8> = (0..lag).map(|_| rng.below(26) as u8).collect();
                let ct = encrypt(cell, sign, &x, &pt, &primer, lag);
                let anc: Vec<(usize, u8)> = positions.iter().map(|&p| (p, pt[p])).collect();
                let (r, _, _) = decide(&ct, &anc, cell, sign, lag, 100_000_000, true);
                if r == 1 {
                    acc += 1;
                } else if r == 2 {
                    und += 1;
                }
                // random ct, same planted anchors plaintext, same lag
                let rct: Vec<u8> = (0..N).map(|_| rng.below(26) as u8).collect();
                let (r2, _, _) = decide(&rct, &anc, cell, sign, lag, 100_000_000, true);
                if r2 == 0 {
                    rej += 1;
                }
                // random ct at a lag with many checks
                let lag2 = if cell.roles().3 { 1 + rng.below(10) as usize } else { 1 + rng.below(21) as usize };
                let rct2: Vec<u8> = (0..N).map(|_| rng.below(26) as u8).collect();
                let (r3, _, _) = decide(&rct2, &anc, cell, sign, lag2, 100_000_000, true);
                tot_full += 1;
                if r3 == 0 {
                    rej_full += 1;
                }
            }
            println!(
                "{{\"cell\":\"{}\",\"sign\":\"{}\",\"planted_accepted\":{},\"planted_undecided\":{},\"trials\":100,\"random_ct_rejected_same_lag\":{},\"random_ct_rejected_low_lag\":{},\"low_lag_trials\":{}}}",
                cell.name(), sign.name(), acc, und, rej, rej_full, tot_full
            );
        }
    }
}

fn cmd_autokey(nseeds: u64, budget: u64) {
    let anc0 = anchors();
    let positions: Vec<usize> = anc0.iter().map(|a| a.0).collect();
    let k4ct = k4();
    let mut out = std::io::stdout().lock();
    let sel = env::var("CELLSEL").ok();
    for cell in CELLS {
        if let Some(s) = &sel {
            if !s.split(',').any(|x| x == cell.name()) {
                continue;
            }
        }
        for sign in SIGNS {
            let mut perlag = vec![0u32; 97];
            let mut minlag = 999usize;
            let mut k4line = String::new();
            let mut k4count = 0;
            let mut maxnodes = 0;
            for lag in 1..=96 {
                let (r, checks, nodes) = decide(&k4ct, &anc0, cell, sign, lag, budget, true);
                maxnodes = maxnodes.max(nodes);
                if r == 1 {
                    k4count += 1;
                }
                k4line.push_str(&format!("{}:{}:{},", lag, r, checks));
            }
            let mut nulls = Vec::new();
            let mut nund = 0;
            let mut low_solvable = 0; // shuffles solvable at some lag with all checks for a-d (1..=21)
            let mut nmax = 0u64;
            for seed in 1..=nseeds {
                let ct = shuffled(seed);
                let anc: Vec<(usize, u8)> = positions.iter().zip(anc0.iter()).map(|(&p, a)| (p, a.1)).collect();
                let mut cnt = 0;
                let mut lowsol = false;
                for lag in 1..=96 {
                    let (r, _, nodes) = decide(&ct, &anc, cell, sign, lag, budget, false);
                    nmax = nmax.max(nodes);
                    if r == 1 {
                        cnt += 1;
                        perlag[lag] += 1;
                        minlag = minlag.min(lag);
                        if lag <= 21 {
                            lowsol = true;
                        }
                    }
                    if r == 2 {
                        nund += 1;
                    }
                }
                if lowsol {
                    low_solvable += 1;
                }
                nulls.push(cnt);
            }
            let ge = nulls.iter().filter(|&&c| c >= k4count).count();
            let mean = nulls.iter().sum::<i32>() as f64 / nulls.len().max(1) as f64;
            writeln!(
                out,
                "{{\"cell\":\"{}\",\"sign\":\"{}\",\"k4_solvable\":{},\"k4_maxnodes\":{},\"null_mean\":{:.3},\"null_min\":{},\"null_max\":{},\"p_ge\":{},\"nseeds\":{},\"null_undecided_cells\":{},\"null_max_nodes\":{},\"null_solvable_at_lag_le_21\":{},\"null_min_solvable_lag\":{},\"null_per_lag\":{:?},\"null_counts\":{:?},\"k4_lags\":\"{}\"}}",
                cell.name(), sign.name(), k4count, maxnodes, mean,
                nulls.iter().min().unwrap_or(&0), nulls.iter().max().unwrap_or(&0), ge, nseeds, nund, nmax, low_solvable, minlag, &perlag[1..], nulls, k4line
            ).unwrap();
            out.flush().unwrap();
        }
    }
}

// ---------------- cell f ----------------
struct SelfKey {
    alphs: Vec<Vec<u8>>,
    cfgs: Vec<(usize, usize, Sign, usize)>,
    routes: Vec<kryptos_k4::Route>,
}
fn posof(a: &[u8]) -> [u8; 26] {
    let mut p = [0u8; 26];
    for (i, &l) in a.iter().enumerate() {
        p[l as usize] = i as u8;
    }
    p
}
impl SelfKey {
    fn new() -> Self {
        use kryptos_k4::eliminate::registered_alphabets;
        let alphs: Vec<Vec<u8>> = registered_alphabets().iter().map(|a| a.symbols().bytes().map(|b| b - b'A').collect()).collect();
        let mut cfgs = Vec::new();
        for pi in 0..alphs.len() {
            for ci in 0..alphs.len() {
                for s in SIGNS {
                    cfgs.push((pi, ci, s, pi));
                    if alphs[pi] != alphs[ci] {
                        cfgs.push((pi, ci, s, ci));
                    }
                }
            }
        }
        let routes = kryptos_k4::registered_routes(48);
        SelfKey { alphs, cfgs, routes }
    }
    /// returns histogram of matches, total matches, list of full (route, cfg)
    fn run(&self, ct: &[u8], anc: &[(usize, u8)], perms: &[Vec<usize>]) -> ([u64; 25], u64, Vec<(usize, usize)>) {
        let req: Vec<[u8; 24]> = self
            .cfgs
            .iter()
            .map(|&(pi, ci, s, ki)| {
                let pp = posof(&self.alphs[pi]);
                let cp = posof(&self.alphs[ci]);
                let mut r = [0u8; 24];
                for (j, &(i, p)) in anc.iter().enumerate() {
                    let cidx = cp[ct[i] as usize];
                    let pidx = pp[p as usize];
                    let k = (0..26u8).find(|&k| s.enc(pidx, k) == cidx).unwrap();
                    r[j] = self.alphs[ki][k as usize];
                }
                r
            })
            .collect();
        let nthreads = 10;
        let chunk = perms.len().div_ceil(nthreads);
        let results: Vec<([u64; 25], u64, Vec<(usize, usize)>)> = std::thread::scope(|sc| {
            let hs: Vec<_> = perms
                .chunks(chunk)
                .enumerate()
                .map(|(ci, ch)| {
                    let req = &req;
                    sc.spawn(move || {
                        let mut h = [0u64; 25];
                        let mut tot = 0u64;
                        let mut full = Vec::new();
                        for (oi, o) in ch.iter().enumerate() {
                            let mut ca = [0u8; 24];
                            for (j, &(i, _)) in anc.iter().enumerate() {
                                ca[j] = ct[o[i]];
                            }
                            for (ri, r) in req.iter().enumerate() {
                                let mut m = 0u32;
                                for j in 0..24 {
                                    m += (r[j] == ca[j]) as u32;
                                }
                                h[m as usize] += 1;
                                tot += m as u64;
                                if m == 24 {
                                    full.push((ci * chunk + oi, ri));
                                }
                            }
                        }
                        (h, tot, full)
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut h = [0u64; 25];
        let mut t = 0;
        let mut f = Vec::new();
        for (hh, tt, ff) in results {
            for i in 0..25 {
                h[i] += hh[i];
            }
            t += tt;
            f.extend(ff);
        }
        (h, t, f)
    }
}
fn inv_perm(o: &[usize]) -> Vec<usize> {
    let mut v = vec![0; o.len()];
    for (j, &x) in o.iter().enumerate() {
        v[x] = j;
    }
    v
}
fn summarize(label: &str, seed: u64, h: &[u64; 25], t: u64) {
    let total: u64 = h.iter().sum();
    let best = (0..25).rev().find(|&i| h[i] > 0).unwrap();
    let ge9: u64 = h[9..].iter().sum();
    let ge10: u64 = h[10..].iter().sum();
    println!(
        "{{\"reading\":\"{}\",\"seed\":{},\"configs\":{},\"full\":{},\"best\":{},\"at_best\":{},\"ge9\":{},\"ge10\":{},\"mean\":{:.6},\"hist\":{:?}}}",
        label, seed, total, h[24], best, h[best], ge9, ge10, t as f64 / total as f64, h
    );
}
fn cmd_selfkey(nseeds: u64) {
    let sk = SelfKey::new();
    eprintln!("alphabets {} routes {} configs {}", sk.alphs.len(), sk.routes.len(), sk.cfgs.len());
    let anc = anchors();
    let perms_a: Vec<Vec<usize>> = sk.routes.iter().map(|r| r.order.clone()).collect();
    let perms_b: Vec<Vec<usize>> = sk.routes.iter().map(|r| inv_perm(&r.order)).collect();
    let k = k4();
    let (h, t, f) = sk.run(&k, &anc, &perms_a);
    summarize("A", 0, &h, t);
    eprintln!("A full {:?}", f);
    let (h, t, f) = sk.run(&k, &anc, &perms_b);
    summarize("B", 0, &h, t);
    eprintln!("B full {:?}", f);
    // per variant best for reading A
    for suffix in ["", " inverse", " reversed", " inverse reversed"] {
        let idx: Vec<usize> = (0..sk.routes.len())
            .filter(|&i| {
                let l = &sk.routes[i].label;
                let base = !l.ends_with(" inverse") && !l.ends_with(" reversed");
                match suffix {
                    "" => base,
                    " inverse" => l.ends_with(" inverse"),
                    " reversed" => l.ends_with(" reversed") && !l.ends_with(" inverse reversed"),
                    _ => l.ends_with(" inverse reversed"),
                }
            })
            .collect();
        let ps: Vec<Vec<usize>> = idx.iter().map(|&i| perms_a[i].clone()).collect();
        let (h, t, _) = sk.run(&k, &anc, &ps);
        summarize(&format!("A-variant[{}] n={}", suffix.trim(), ps.len()), 0, &h, t);
    }
    for seed in 1..=nseeds {
        let ct = shuffled(seed);
        let (h, t, _) = sk.run(&ct, &anc, &perms_a);
        summarize("A", seed, &h, t);
    }
}
fn cmd_selfkey_control(trials: u64) {
    let sk = SelfKey::new();
    let perms_a: Vec<Vec<usize>> = sk.routes.iter().map(|r| r.order.clone()).collect();
    let mut rng = Rng(777);
    let positions: Vec<usize> = anchors().iter().map(|a| a.0).collect();
    for t in 0..trials {
        let ct: Vec<u8> = (0..N).map(|_| rng.below(26) as u8).collect();
        let ri = rng.below(sk.routes.len() as u64) as usize;
        let cfg = rng.below(sk.cfgs.len() as u64) as usize;
        let (pi, ci, s, ki) = sk.cfgs[cfg];
        let o = &sk.routes[ri].order;
        let cp = posof(&sk.alphs[ci]);
        let kp = posof(&sk.alphs[ki]);
        let pt: Vec<u8> = (0..N).map(|i| sk.alphs[pi][s.dec(cp[ct[i] as usize], kp[ct[o[i]] as usize]) as usize]).collect();
        let pp = posof(&sk.alphs[pi]);
        for i in 0..N {
            assert_eq!(sk.alphs[ci][s.enc(pp[pt[i] as usize], kp[ct[o[i]] as usize]) as usize], ct[i]);
        }
        let anc: Vec<(usize, u8)> = positions.iter().map(|&p| (p, pt[p])).collect();
        let (h, _, f) = sk.run(&ct, &anc, &perms_a);
        let found = f.contains(&(ri, cfg));
        let ge8: u64 = h[8..24].iter().sum();
        println!("{{\"trial\":{},\"route\":\"{}\",\"found_planted\":{},\"full_matches\":{},\"ge8_nonfull\":{}}}", t, sk.routes[ri].label, found, f.len(), ge8);
    }
}

fn main() {
    let a: Vec<String> = env::args().collect();
    if env::var("NOSYM").is_ok() {
        SYMMETRY.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    match a.get(1).map(|s| s.as_str()) {
        Some("control") => cmd_control(),
        Some("dump") => {
            let n: u64 = a[2].parse().unwrap();
            let v: Vec<String> = (1..=n).map(|s| format!("{{\"seed\":{},\"ciphertext\":\"{}\"}}", s, shuffled(s).iter().map(|&x| (b'A' + x) as char).collect::<String>())).collect();
            println!("{{\"rng\":\"splitmix64 Fisher-Yates, state seed*0x1000193^0x4B34\",\"shuffles\":[{}]}}", v.join(","));
        }
        Some("autokey") => cmd_autokey(a[2].parse().unwrap(), a[3].parse().unwrap()),
        Some("selfkey") => cmd_selfkey(a[2].parse().unwrap()),
        Some("selfkey-control") => cmd_selfkey_control(a[2].parse().unwrap()),
        _ => eprintln!("usage: control | autokey NSEEDS BUDGET | selfkey NSEEDS | selfkey-control TRIALS"),
    }
}
