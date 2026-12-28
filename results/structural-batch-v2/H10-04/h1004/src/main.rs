//! H10-04 scorer: autokey with arbitrary alphabets (cells a-e) and K4 as its
//! own running key under the repo's route permutations (cell f).
//!
//! Usage:
//!   h1004 control  <out.json>
//!   h1004 autokey  <out.json> <shuffles> <budget>
//!   h1004 selfkey  <out.json> <shuffles>
//!
//! Conventions (as src/eliminate.rs): Vigenere c = p + k, Beaufort c = k - p,
//! variant Beaufort c = p - k (mod 26) on alphabet indices. A free alphabet X
//! maps letters to 0..25 injectively; S is the standard alphabet.

mod crt;

use kryptos_k4::eliminate::{KeyedAlphabet, Problem, Sign, Tableau, registered_alphabets};
use kryptos_k4::route_elimination::registered_routes;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde_json::{Value, json};
use std::time::Instant;

const N: usize = 97;
const CT_STR: &str =
    "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
const UN: u8 = u8::MAX;
const MAX_LAG: usize = 96;
const ROUTE_WIDTH: usize = 48; // repo default (EliminationOptions::max_route_width)

// ---------------------------------------------------------------- problem --

fn k4() -> (Vec<u8>, [Option<u8>; N]) {
    let problem = Problem::k4();
    let ct: Vec<u8> = CT_STR.bytes().map(|b| b - b'A').collect();
    assert_eq!(problem.ciphertext, ct, "repo ciphertext differs from task facts");
    let mut plain_at = [None; N];
    for (start, word) in [(21usize, "EASTNORTHEAST"), (63, "BERLINCLOCK")] {
        for (o, b) in word.bytes().enumerate() {
            plain_at[start + o] = Some(b - b'A');
        }
    }
    assert_eq!(problem.anchors.len(), 24);
    for a in &problem.anchors {
        assert_eq!(plain_at[a.position], Some(a.plain), "repo anchor differs");
        assert_eq!(ct[a.position], a.cipher);
    }
    (ct, plain_at)
}

fn anchor_positions(plain_at: &[Option<u8>; N]) -> Vec<usize> {
    (0..N).filter(|&i| plain_at[i].is_some()).collect()
}

fn shuffled(ct: &[u8], seed: u64) -> Vec<u8> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut s = ct.to_vec();
    s.shuffle(&mut rng);
    s
}

fn sign_label(s: Sign) -> &'static str {
    match s {
        Sign::Vigenere => "vigenere",
        Sign::Beaufort => "beaufort",
        Sign::VariantBeaufort => "variant-beaufort",
    }
}

// --------------------------------------------------------------- variants --

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Variant {
    A,
    B,
    C,
    D,
    EA,
    EB,
    EC,
}

impl Variant {
    const ALL: [Variant; 7] = [
        Variant::A,
        Variant::B,
        Variant::C,
        Variant::D,
        Variant::EA,
        Variant::EB,
        Variant::EC,
    ];
    fn label(self) -> &'static str {
        match self {
            Variant::A => "a: ct-autokey, K free (key alphabet), plain/cipher standard",
            Variant::B => "b: ct-autokey, P free, key read in standard (Quagmire I style)",
            Variant::C => "c: ct-autokey, C free, key read in C (Quagmire II style)",
            Variant::D => "d: ct-autokey, one free M for plain, cipher, key (Quagmire III style)",
            Variant::EA => "e(a): pt-autokey, K free, plain/cipher standard",
            Variant::EB => "e(b): pt-autokey, P free, key read in standard",
            Variant::EC => "e(c): pt-autokey, C free, key read in C",
        }
    }
    fn id(self) -> &'static str {
        match self {
            Variant::A => "a",
            Variant::B => "b",
            Variant::C => "c",
            Variant::D => "d",
            Variant::EA => "e-a",
            Variant::EB => "e-b",
            Variant::EC => "e-c",
        }
    }
    fn plaintext_autokey(self) -> bool {
        matches!(self, Variant::EA | Variant::EB | Variant::EC)
    }
    fn cipher_var(self) -> bool {
        matches!(self, Variant::C | Variant::D | Variant::EC)
    }
    fn plain_var(self) -> bool {
        matches!(self, Variant::B | Variant::D | Variant::EB)
    }
    fn key_var(self) -> bool {
        matches!(
            self,
            Variant::A | Variant::C | Variant::D | Variant::EA | Variant::EC
        )
    }
}

/// (cipher, plain, key) coefficients of the relation  sum = 0 (mod 26).
fn sign_coefs(s: Sign) -> (i32, i32, i32) {
    match s {
        Sign::Vigenere => (1, -1, -1),       // c - p - k = 0
        Sign::Beaufort => (1, 1, -1),        // c + p - k = 0
        Sign::VariantBeaufort => (1, -1, 1), // c - p + k = 0
    }
}

/// Linear constraint: sum coefs[t] * X(vars[t]) + k == 0 (mod 26).
#[derive(Clone, Copy, Debug)]
struct Con {
    vars: [u8; 3],
    coefs: [u8; 3],
    n: u8,
    k: u8,
}

struct Cell {
    checks: usize,
    contradiction: bool,
    cons: Vec<Con>,
}

fn build(variant: Variant, sign: Sign, lag: usize, ct: &[u8], plain_at: &[Option<u8>; N]) -> Cell {
    let (cc, cp, ck) = sign_coefs(sign);
    let mut checks = 0;
    let mut contradiction = false;
    let mut cons = Vec::new();
    for i in lag..N {
        let Some(p) = plain_at[i] else { continue };
        let kl = if variant.plaintext_autokey() {
            match plain_at[i - lag] {
                Some(q) => q,
                None => continue,
            }
        } else {
            ct[i - lag]
        };
        let c = ct[i];
        checks += 1;
        let mut co = [0i32; 26];
        let mut konst = 0i32;
        for (is_var, letter, coef) in [
            (variant.cipher_var(), c, cc),
            (variant.plain_var(), p, cp),
            (variant.key_var(), kl, ck),
        ] {
            if is_var {
                co[letter as usize] += coef;
            } else {
                konst += coef * letter as i32;
            }
        }
        let mut con = Con {
            vars: [0; 3],
            coefs: [0; 3],
            n: 0,
            k: konst.rem_euclid(26) as u8,
        };
        for (l, &v) in co.iter().enumerate() {
            let v = v.rem_euclid(26);
            if v != 0 {
                con.vars[con.n as usize] = l as u8;
                con.coefs[con.n as usize] = v as u8;
                con.n += 1;
            }
        }
        if con.n == 0 {
            if con.k != 0 {
                contradiction = true;
            }
        } else {
            cons.push(con);
        }
    }
    Cell {
        checks,
        contradiction,
        cons,
    }
}

// ----------------------------------------------------------------- solver --

fn inv26(a: u8) -> Option<u8> {
    (1..26u8).find(|&x| (a as u32 * x as u32) % 26 == 1)
}
fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 { a } else { gcd(b, a % b) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Sat,
    Unsat,
    Budget,
}

struct Solver<'a> {
    cons: &'a [Con],
    adj: Vec<Vec<usize>>,
    inv: [Option<u8>; 26],
    val: [u8; 26],
    used: u32,
    trail: Vec<u8>,
    queue: Vec<u8>,
    order: Vec<u8>,
    nodes: u64,
    budget: u64,
}

impl<'a> Solver<'a> {
    fn new(cons: &'a [Con], budget: u64) -> Self {
        let mut adj = vec![Vec::new(); 26];
        let mut degree = [0usize; 26];
        for (ci, c) in cons.iter().enumerate() {
            for t in 0..c.n as usize {
                adj[c.vars[t] as usize].push(ci);
                degree[c.vars[t] as usize] += 1;
            }
        }
        // Greedy static order: most constraints shared with chosen vars, then degree.
        let mut order: Vec<u8> = Vec::new();
        let mut chosen = [false; 26];
        let involved: Vec<u8> = (0..26u8).filter(|&l| degree[l as usize] > 0).collect();
        while order.len() < involved.len() {
            let mut best: Option<(usize, usize, u8)> = None;
            for &l in &involved {
                if chosen[l as usize] {
                    continue;
                }
                let shared = adj[l as usize]
                    .iter()
                    .filter(|&&ci| {
                        let c = &cons[ci];
                        (0..c.n as usize).any(|t| chosen[c.vars[t] as usize])
                    })
                    .count();
                let key = (shared, degree[l as usize], l);
                if best.is_none_or(|b| (key.0, key.1) > (b.0, b.1)) {
                    best = Some(key);
                }
            }
            let l = best.unwrap().2;
            chosen[l as usize] = true;
            order.push(l);
        }
        let mut inv = [None; 26];
        for (a, slot) in inv.iter_mut().enumerate() {
            *slot = inv26(a as u8);
        }
        Solver {
            cons,
            adj,
            inv,
            val: [UN; 26],
            used: 0,
            trail: Vec::new(),
            queue: Vec::new(),
            order,
            nodes: 0,
            budget,
        }
    }

    fn set(&mut self, v: u8, x: u8) -> bool {
        let cur = self.val[v as usize];
        if cur != UN {
            return cur == x;
        }
        if self.used & (1 << x) != 0 {
            return false;
        }
        self.val[v as usize] = x;
        self.used |= 1 << x;
        self.trail.push(v);
        self.queue.push(v);
        true
    }

    fn undo(&mut self, mark: usize) {
        while self.trail.len() > mark {
            let v = self.trail.pop().unwrap();
            self.used &= !(1 << self.val[v as usize]);
            self.val[v as usize] = UN;
        }
    }

    fn check(&mut self, ci: usize) -> bool {
        let c = self.cons[ci];
        let mut sum = c.k as u32;
        let mut unknown = 0usize;
        let mut cnt = 0;
        for t in 0..c.n as usize {
            let x = self.val[c.vars[t] as usize];
            if x == UN {
                cnt += 1;
                unknown = t;
            } else {
                sum += c.coefs[t] as u32 * x as u32;
            }
        }
        sum %= 26;
        match cnt {
            0 => sum == 0,
            1 => {
                let a = c.coefs[unknown];
                let target = (26 - sum) % 26;
                match self.inv[a as usize] {
                    Some(ai) => self.set(c.vars[unknown], ((target * ai as u32) % 26) as u8),
                    None => target % gcd(a as u32, 26) == 0,
                }
            }
            _ => true,
        }
    }

    fn propagate(&mut self) -> bool {
        while let Some(v) = self.queue.pop() {
            for idx in 0..self.adj[v as usize].len() {
                let ci = self.adj[v as usize][idx];
                if !self.check(ci) {
                    self.queue.clear();
                    return false;
                }
            }
        }
        true
    }

    fn dfs(&mut self) -> Result<bool, ()> {
        let Some(&v) = self.order.iter().find(|&&v| self.val[v as usize] == UN) else {
            return Ok(true);
        };
        for x in 0..26u8 {
            if self.used & (1 << x) != 0 {
                continue;
            }
            self.nodes += 1;
            if self.nodes > self.budget {
                return Err(());
            }
            let mark = self.trail.len();
            if self.set(v, x) && self.propagate() && self.dfs()? {
                return Ok(true);
            }
            self.queue.clear();
            self.undo(mark);
        }
        Ok(false)
    }

    fn solve(&mut self) -> Status {
        for ci in 0..self.cons.len() {
            if !self.check(ci) || !self.propagate() {
                return Status::Unsat;
            }
        }
        match self.dfs() {
            Ok(true) => Status::Sat,
            Ok(false) => Status::Unsat,
            Err(()) => Status::Budget,
        }
    }
}

fn verify_witness(cons: &[Con], val: &[u8; 26]) -> bool {
    let mut used = 0u32;
    for &x in val.iter().filter(|&&x| x != UN) {
        if used & (1 << x) != 0 {
            return false;
        }
        used |= 1 << x;
    }
    cons.iter().all(|c| {
        let mut s = c.k as u32;
        for t in 0..c.n as usize {
            let x = val[c.vars[t] as usize];
            if x == UN {
                return false;
            }
            s += c.coefs[t] as u32 * x as u32;
        }
        s % 26 == 0
    })
}

/// Alphabet order string: position v holds the letter X maps to v ('.' if unset).
fn witness_string(val: &[u8; 26]) -> String {
    let mut out = vec!['.'; 26];
    for (l, &x) in val.iter().enumerate() {
        if x != UN {
            out[x as usize] = (b'A' + l as u8) as char;
        }
    }
    out.into_iter().collect()
}

struct CellResult {
    checks: usize,
    constraints: usize,
    status: Status,
    nodes: u64,
    witness: Option<String>,
}

/// Primary exact solver (CRT split, see crt.rs).
fn score_cell(variant: Variant, sign: Sign, lag: usize, ct: &[u8], plain_at: &[Option<u8>; N], budget: u64) -> CellResult {
    let cell = build(variant, sign, lag, ct, plain_at);
    if cell.contradiction {
        return CellResult {
            checks: cell.checks,
            constraints: cell.cons.len(),
            status: Status::Unsat,
            nodes: 0,
            witness: None,
        };
    }
    let mut s = crt::Crt::new(&cell.cons, budget);
    let status = match s.solve() {
        crt::St::Sat => Status::Sat,
        crt::St::Unsat => Status::Unsat,
        crt::St::Budget => Status::Budget,
    };
    let witness = if status == Status::Sat {
        let w = s.witness();
        assert!(verify_witness(&cell.cons, &w), "CRT witness failed verification");
        Some(witness_string(&w))
    } else {
        None
    };
    CellResult {
        checks: cell.checks,
        constraints: cell.cons.len(),
        status,
        nodes: s.nodes,
        witness,
    }
}

/// Independent second solver (plain backtracking over Z26), for cross-checks.
fn score_cell_dfs26(variant: Variant, sign: Sign, lag: usize, ct: &[u8], plain_at: &[Option<u8>; N], budget: u64) -> CellResult {
    let cell = build(variant, sign, lag, ct, plain_at);
    if cell.contradiction {
        return CellResult {
            checks: cell.checks,
            constraints: cell.cons.len(),
            status: Status::Unsat,
            nodes: 0,
            witness: None,
        };
    }
    let mut s = Solver::new(&cell.cons, budget);
    let status = s.solve();
    let witness = if status == Status::Sat {
        assert!(verify_witness(&cell.cons, &s.val), "witness failed verification");
        Some(witness_string(&s.val))
    } else {
        None
    };
    CellResult {
        checks: cell.checks,
        constraints: cell.cons.len(),
        status,
        nodes: s.nodes,
        witness,
    }
}

fn status_str(s: Status) -> &'static str {
    match s {
        Status::Sat => "solvable",
        Status::Unsat => "impossible",
        Status::Budget => "undecided",
    }
}

// ------------------------------------------------------ synthetic encrypt --

fn random_alphabet(rng: &mut ChaCha8Rng) -> [u8; 26] {
    let mut a: Vec<u8> = (0..26).collect();
    a.shuffle(rng);
    a.try_into().unwrap() // a[letter] = value
}

/// Encrypt plaintext under an autokey variant. `x[letter] = value` is the free
/// alphabet; primer key values are random.
fn encrypt_autokey(variant: Variant, sign: Sign, lag: usize, plain: &[u8], x: &[u8; 26], rng: &mut ChaCha8Rng) -> Vec<u8> {
    let mut xinv = [0u8; 26];
    for l in 0..26 {
        xinv[x[l] as usize] = l as u8;
    }
    let mut ct = vec![0u8; N];
    for i in 0..N {
        let k = if i < lag {
            rng.random_range(0..26u8)
        } else {
            let kl = if variant.plaintext_autokey() { plain[i - lag] } else { ct[i - lag] };
            if variant.key_var() { x[kl as usize] } else { kl }
        };
        let pi = if variant.plain_var() { x[plain[i] as usize] } else { plain[i] };
        let ci = match sign {
            Sign::Vigenere => (pi + k) % 26,
            Sign::Beaufort => (k + 26 - pi) % 26,
            Sign::VariantBeaufort => (pi + 26 - k) % 26,
        };
        ct[i] = if variant.cipher_var() { xinv[ci as usize] } else { ci };
    }
    ct
}

fn informative_lags(variant: Variant, plain_at: &[Option<u8>; N]) -> Vec<usize> {
    (1..=MAX_LAG)
        .filter(|&lag| {
            (lag..N).filter(|&i| plain_at[i].is_some() && (!variant.plaintext_autokey() || plain_at[i - lag].is_some())).count() >= 2
        })
        .collect()
}

// ------------------------------------------------------------ self-key (f) --

struct SelfKeySetup {
    labels: Vec<String>,                   // per tableau+key-alphabet config
    tabs: Vec<([u8; 26], [u8; 26], [u8; 26], [u8; 26], Sign)>, // plain pos, cipher pos, key order, key pos(unused), sign
    route_labels: Vec<String>,
    route_orders: Vec<Vec<usize>>,
}

fn positions(a: &KeyedAlphabet) -> ([u8; 26], [u8; 26]) {
    let sym = a.symbols();
    let mut order = [0u8; 26];
    let mut pos = [0u8; 26];
    for (i, b) in sym.bytes().enumerate() {
        order[i] = b - b'A';
        pos[(b - b'A') as usize] = i as u8;
    }
    (order, pos)
}

fn selfkey_setup() -> SelfKeySetup {
    let alphabets = registered_alphabets();
    let mut labels = Vec::new();
    let mut tabs = Vec::new();
    // Same loop order as eliminate::all_tableaux; key alphabets as eliminate::key_alphabets.
    for plain in &alphabets {
        for cipher in &alphabets {
            for sign in Sign::ALL {
                let t = Tableau { plain, cipher, sign };
                let (_, ppos) = positions(plain);
                let (_, cpos) = positions(cipher);
                let mut keys = vec![("key=pt", plain)];
                if plain != cipher {
                    keys.push(("key=ct", cipher));
                }
                for (kl, ka) in keys {
                    let (korder, kpos) = positions(ka);
                    labels.push(format!(
                        "{} {} pt={} ct={} {kl}",
                        t.kind(),
                        sign_label(sign),
                        plain.label,
                        cipher.label
                    ));
                    tabs.push((ppos, cpos, korder, kpos, sign));
                }
            }
        }
    }
    let routes = registered_routes(ROUTE_WIDTH);
    SelfKeySetup {
        labels,
        tabs,
        route_labels: routes.iter().map(|r| r.label.clone()).collect(),
        route_orders: routes.into_iter().map(|r| r.order).collect(),
    }
}

/// Required key letter at each anchor for each tableau config.
fn required_letters(setup: &SelfKeySetup, ct: &[u8], anchors: &[(usize, u8)]) -> Vec<[u8; 24]> {
    setup
        .tabs
        .iter()
        .map(|(ppos, cpos, korder, _, sign)| {
            let mut r = [0u8; 24];
            for (a, &(i, p)) in anchors.iter().enumerate() {
                let k = sign.key(ppos[p as usize], cpos[ct[i] as usize]);
                r[a] = korder[k as usize];
            }
            r
        })
        .collect()
}

fn route_letters(setup: &SelfKeySetup, ct: &[u8], anchors: &[(usize, u8)]) -> Vec<[u8; 24]> {
    setup
        .route_orders
        .iter()
        .map(|order| {
            let mut q = [0u8; 24];
            for (a, &(i, _)) in anchors.iter().enumerate() {
                q[a] = ct[order[i]];
            }
            q
        })
        .collect()
}

struct SelfKeyScan {
    hist: [u64; 25],
    best: usize,
    best_examples: Vec<(usize, usize)>, // (route, tableau-config)
    best_by_variant: [usize; 4],
}

fn variant_index(label: &str) -> usize {
    if label.ends_with(" inverse reversed") {
        3
    } else if label.ends_with(" reversed") {
        2
    } else if label.ends_with(" inverse") {
        1
    } else {
        0
    }
}

fn selfkey_scan(setup: &SelfKeySetup, ct: &[u8], anchors: &[(usize, u8)], keep: usize, threads: usize) -> SelfKeyScan {
    let r = required_letters(setup, ct, anchors);
    let q = route_letters(setup, ct, anchors);
    let vidx: Vec<usize> = setup.route_labels.iter().map(|l| variant_index(l)).collect();
    let chunk = q.len().div_ceil(threads);
    let parts: Vec<SelfKeyScan> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let r = &r;
                let q = &q;
                let vidx = &vidx;
                s.spawn(move || {
                    let mut out = SelfKeyScan { hist: [0; 25], best: 0, best_examples: Vec::new(), best_by_variant: [0; 4] };
                    let lo = t * chunk;
                    let hi = ((t + 1) * chunk).min(q.len());
                    for ri in lo..hi {
                        let qv = &q[ri];
                        for (ti, rv) in r.iter().enumerate() {
                            let m = qv.iter().zip(rv.iter()).filter(|(a, b)| a == b).count();
                            out.hist[m] += 1;
                            if m > out.best_by_variant[vidx[ri]] {
                                out.best_by_variant[vidx[ri]] = m;
                            }
                            if m > out.best {
                                out.best = m;
                                out.best_examples.clear();
                            }
                            if m == out.best && out.best_examples.len() < keep {
                                out.best_examples.push((ri, ti));
                            }
                        }
                    }
                    out
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut total = SelfKeyScan { hist: [0; 25], best: 0, best_examples: Vec::new(), best_by_variant: [0; 4] };
    for p in parts {
        for m in 0..25 {
            total.hist[m] += p.hist[m];
        }
        for v in 0..4 {
            total.best_by_variant[v] = total.best_by_variant[v].max(p.best_by_variant[v]);
        }
        if p.best > total.best {
            total.best = p.best;
            total.best_examples = p.best_examples;
        } else if p.best == total.best {
            for e in p.best_examples {
                if total.best_examples.len() < keep {
                    total.best_examples.push(e);
                }
            }
        }
    }
    total
}

fn binom_tail(n: usize, p: f64) -> Vec<f64> {
    // P(X >= m) for X ~ Bin(n, p), m = 0..=n
    let mut pmf = vec![0f64; n + 1];
    let mut c = 1f64;
    for k in 0..=n {
        if k > 0 {
            c = c * (n - k + 1) as f64 / k as f64;
        }
        pmf[k] = c * p.powi(k as i32) * (1.0 - p).powi((n - k) as i32);
    }
    let mut tail = vec![0f64; n + 2];
    for m in (0..=n).rev() {
        tail[m] = tail[m + 1] + pmf[m];
    }
    tail.truncate(n + 1);
    tail
}

// ------------------------------------------------------------------ modes --

fn run_control(out: &str) {
    let (_, plain_at) = k4();
    let anchors = anchor_positions(&plain_at);
    let mut rng = ChaCha8Rng::seed_from_u64(20261228);
    let mut rows = Vec::new();
    let trials: u64 = 100;
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    for (vi, variant) in Variant::ALL.into_iter().enumerate() {
        let lags = informative_lags(variant, &plain_at);
        for (si, sign) in Sign::ALL.into_iter().enumerate() {
            // Each trial has its own RNG: seed 20261228 + 1_000_000*variant + 10_000*sign + trial.
            let run_trial = |t: u64| -> [u64; 8] {
                let mut rng = ChaCha8Rng::seed_from_u64(20261228 + 1_000_000 * vi as u64 + 10_000 * si as u64 + t);
                let mut o = [0u64; 8]; // accepted, rand_rejected, wrong_rejected, wrong_total, wrong_inf_rej, wrong_inf_tot, undecided, max_nodes
                let x = random_alphabet(&mut rng);
                let plain: Vec<u8> = (0..N).map(|_| rng.random_range(0..26u8)).collect();
                let lag = lags[rng.random_range(0..lags.len())];
                let ct = encrypt_autokey(variant, sign, lag, &plain, &x, &mut rng);
                let mut pa = [None; N];
                for &i in &anchors {
                    pa[i] = Some(plain[i]);
                }
                let r = score_cell(variant, sign, lag, &ct, &pa, 2_000_000_000);
                o[7] = r.nodes;
                if r.status == Status::Sat {
                    o[0] += 1;
                }
                // Random configuration 1: uniformly random ciphertext, same anchors and lag.
                let rct: Vec<u8> = (0..N).map(|_| rng.random_range(0..26u8)).collect();
                match score_cell(variant, sign, lag, &rct, &pa, 2_000_000_000).status {
                    Status::Unsat => o[1] += 1,
                    Status::Budget => o[6] += 1,
                    _ => {}
                }
                // Random configuration 2: planted ciphertext, every other lag.
                for wl in 1..=MAX_LAG {
                    if wl == lag {
                        continue;
                    }
                    let w = score_cell(variant, sign, wl, &ct, &pa, 2_000_000_000);
                    o[3] += 1;
                    let inf = lags.contains(&wl);
                    if inf {
                        o[5] += 1;
                    }
                    match w.status {
                        Status::Unsat => {
                            o[2] += 1;
                            if inf {
                                o[4] += 1;
                            }
                        }
                        Status::Budget => o[6] += 1,
                        _ => {}
                    }
                }
                o
            };
            let ts: Vec<u64> = (0..trials).collect();
            let chunk = ts.len().div_ceil(threads);
            let parts: Vec<[u64; 8]> = std::thread::scope(|s| {
                let hs: Vec<_> = ts.chunks(chunk).map(|c| { let rt = &run_trial; s.spawn(move || c.iter().map(|&t| rt(t)).collect::<Vec<_>>()) }).collect();
                hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
            });
            let mut o = [0u64; 8];
            for p in &parts {
                for k in 0..7 {
                    o[k] += p[k];
                }
                o[7] = o[7].max(p[7]);
            }
            let [accepted, rand_rejected, wrong_rejected, wrong_total, wrong_informative_rejected, wrong_informative_total, undecided, max_nodes] = o;
            println!(
                "control {} {}: planted accepted {accepted}/{trials}; random-ct rejected {rand_rejected}/{trials}; wrong-lag rejected {wrong_rejected}/{wrong_total} (informative {wrong_informative_rejected}/{wrong_informative_total}); undecided {undecided}",
                variant.id(),
                sign_label(sign)
            );
            rows.push(json!({
                "cell": variant.id(), "sign": sign_label(sign), "trials": trials,
                "planted_accepted": accepted,
                "random_ciphertext_rejected": rand_rejected,
                "wrong_lag_rejected": wrong_rejected, "wrong_lag_total": wrong_total,
                "wrong_informative_lag_rejected": wrong_informative_rejected,
                "wrong_informative_lag_total": wrong_informative_total,
                "undecided": undecided, "max_nodes_planted": max_nodes,
                "lags_drawn_from": lags,
            }));
        }
    }
    // Self-key (f) control: random ciphertext, plaintext defined by decryption.
    let setup = selfkey_setup();
    let mut frows = Vec::new();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    for trial in 0..12 {
        let ri = rng.random_range(0..setup.route_orders.len());
        let ti = rng.random_range(0..setup.tabs.len());
        let ct: Vec<u8> = (0..N).map(|_| rng.random_range(0..26u8)).collect();
        let (ppos, cpos, korder, kpos, sign) = setup.tabs[ti];
        let _ = korder;
        let mut porder = [0u8; 26];
        for l in 0..26 {
            porder[ppos[l] as usize] = l as u8;
        }
        let order = &setup.route_orders[ri];
        let plain: Vec<u8> = (0..N)
            .map(|i| {
                let k = kpos[ct[order[i]] as usize];
                porder[sign.plain(k, cpos[ct[i] as usize]) as usize]
            })
            .collect();
        let anc: Vec<(usize, u8)> = anchors.iter().map(|&i| (i, plain[i])).collect();
        let r = required_letters(&setup, &ct, &anc);
        let q = route_letters(&setup, &ct, &anc);
        let planted_matches = q[ri].iter().zip(r[ti].iter()).filter(|(a, b)| a == b).count();
        let scan = selfkey_scan(&setup, &ct, &anc, 50, threads);
        let full = scan.hist[24];
        println!(
            "control f trial {trial}: planted {} / {} -> {planted_matches}/24; configs with 24/24: {full}; hist[>=8]={}",
            setup.route_labels[ri],
            setup.labels[ti],
            scan.hist[8..].iter().sum::<u64>()
        );
        frows.push(json!({
            "route": setup.route_labels[ri], "tableau": setup.labels[ti],
            "planted_matches": planted_matches, "full_match_configs": full,
            "planted_in_best_examples": scan.best_examples.iter().any(|&(a, b)| a == ri && b == ti),
            "histogram": scan.hist.to_vec(),
        }));
    }
    let v = json!({"autokey_controls": rows, "selfkey_controls": frows});
    std::fs::write(out, serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

fn run_autokey(out: &str, shuffles: u64, budget: u64) {
    let (ct, plain_at) = k4();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let t0 = Instant::now();
    let mut k4rows = Vec::new();
    // observed solvable-lag counts per (variant, sign)
    let mut observed = std::collections::BTreeMap::new();
    for variant in Variant::ALL {
        for sign in Sign::ALL {
            let mut solvable = Vec::new();
            let mut undecided = Vec::new();
            let mut impossible = Vec::new();
            for lag in 1..=MAX_LAG {
                let tc = Instant::now();
                let r = score_cell(variant, sign, lag, &ct, &plain_at, budget);
                if std::env::var("H1004_VERBOSE").is_ok() { eprintln!("cell {} {} lag={lag} checks={} {} nodes={} {:.2}s", variant.id(), sign_label(sign), r.checks, status_str(r.status), r.nodes, tc.elapsed().as_secs_f64()); }
                match r.status {
                    Status::Sat => solvable.push(lag),
                    Status::Unsat => impossible.push(lag),
                    Status::Budget => undecided.push(lag),
                }
                k4rows.push(json!({
                    "cell": variant.id(), "sign": sign_label(sign), "lag": lag,
                    "checks": r.checks, "constraints": r.constraints,
                    "verdict": status_str(r.status), "nodes": r.nodes, "witness_alphabet": r.witness,
                }));
            }
            println!(
                "K4 {} {}: impossible {} lags, solvable {:?}, undecided {:?}",
                variant.id(),
                sign_label(sign),
                impossible.len(),
                solvable,
                undecided
            );
            observed.insert((variant.id(), sign_label(sign)), (solvable, undecided));
        }
    }
    println!("K4 scored in {:.1}s", t0.elapsed().as_secs_f64());
    // Shuffle null.
    let seeds: Vec<u64> = (1..=shuffles).collect();
    let chunk = seeds.len().div_ceil(threads).max(1);
    // per seed: per (variant, sign, lag) status
    let results: Vec<(u64, Vec<Status>, u64)> = std::thread::scope(|s| {
        let handles: Vec<_> = seeds
            .chunks(chunk)
            .map(|cs| {
                let plain_at = &plain_at;
                let ct = &ct;
                s.spawn(move || {
                    cs.iter()
                        .map(|&seed| {
                            let sct = shuffled(ct, seed);
                            let mut st = Vec::new();
                            let mut maxn = 0;
                            for variant in Variant::ALL {
                                for sign in Sign::ALL {
                                    for lag in 1..=MAX_LAG {
                                        let r = score_cell(variant, sign, lag, &sct, plain_at, budget);
                                        if std::env::var("H1004_VERBOSE").is_ok() && r.nodes > 100_000 { let c = build(variant, sign, lag, &sct, plain_at); let nv: std::collections::BTreeSet<u8> = c.cons.iter().flat_map(|x| x.vars[..x.n as usize].to_vec()).collect(); eprintln!("hard seed={seed} {} {} lag={lag} cons={} vars={} {} nodes={}", variant.id(), sign_label(sign), c.cons.len(), nv.len(), status_str(r.status), r.nodes); }
                                        maxn = maxn.max(r.nodes);
                                        st.push(r.status);
                                    }
                                }
                            }
                            (seed, st, maxn)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    println!("shuffles scored in {:.1}s", t0.elapsed().as_secs_f64());
    let mut summary = Vec::new();
    let mut idx = 0;
    let max_nodes_shuffle = results.iter().map(|r| r.2).max().unwrap_or(0);
    for variant in Variant::ALL {
        for sign in Sign::ALL {
            let (solv, und) = &observed[&(variant.id(), sign_label(sign))];
            let obs = solv.len();
            let mut null_counts = Vec::new();
            let mut null_undecided = 0;
            let mut per_lag_rate = vec![0usize; MAX_LAG + 1];
            for (_, st, _) in &results {
                let mut c = 0;
                for lag in 1..=MAX_LAG {
                    match st[idx + lag - 1] {
                        Status::Sat => {
                            c += 1;
                            per_lag_rate[lag] += 1;
                        }
                        Status::Budget => null_undecided += 1,
                        _ => {}
                    }
                }
                null_counts.push(c);
            }
            idx += MAX_LAG;
            let ge = null_counts.iter().filter(|&&c| c >= obs).count();
            let mean = null_counts.iter().sum::<usize>() as f64 / null_counts.len().max(1) as f64;
            let (mn, mx) = (
                *null_counts.iter().min().unwrap_or(&0),
                *null_counts.iter().max().unwrap_or(&0),
            );
            // Per-lag: probability a shuffle is solvable at each lag where K4 is solvable.
            let k4_solvable_lag_null: Vec<Value> = solv
                .iter()
                .map(|&lag| json!({"lag": lag, "shuffle_solvable_fraction": per_lag_rate[lag] as f64 / shuffles as f64}))
                .collect();
            println!(
                "null {} {}: observed solvable lags {obs}; shuffle mean {mean:.2} [{mn},{mx}]; P(null>=obs)={}/{}",
                variant.id(),
                sign_label(sign),
                ge,
                shuffles
            );
            summary.push(json!({
                "cell": variant.id(), "label": variant.label(), "sign": sign_label(sign),
                "k4_solvable_lags": solv, "k4_undecided_lags": und,
                "k4_solvable_count": obs,
                "shuffle_counts": null_counts, "shuffle_mean": mean, "shuffle_min": mn, "shuffle_max": mx,
                "shuffle_at_or_above": ge, "shuffles": shuffles,
                "empirical_p": ge as f64 / shuffles as f64,
                "empirical_p_plus_one": (ge + 1) as f64 / (shuffles + 1) as f64,
                "shuffle_undecided_cells": null_undecided,
                "per_lag_shuffle_solvable_fraction": (1..=MAX_LAG).map(|l| per_lag_rate[l] as f64 / shuffles as f64).collect::<Vec<_>>(),
                "k4_solvable_lag_null": k4_solvable_lag_null,
            }));
        }
    }
    let v = json!({
        "budget_nodes_per_cell": budget,
        "max_lag": MAX_LAG,
        "shuffle_seeds": format!("1..={shuffles} (ChaCha8Rng::seed_from_u64(seed), SliceRandom::shuffle of the 97 ciphertext letters)"),
        "max_nodes_any_shuffle_cell": max_nodes_shuffle,
        "k4_cells": k4rows,
        "summary": summary,
        "elapsed_seconds": t0.elapsed().as_secs_f64(),
    });
    std::fs::write(out, serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

fn run_selfkey(out: &str, shuffles: u64) {
    let (ct, plain_at) = k4();
    let anchors = anchor_positions(&plain_at);
    let anc: Vec<(usize, u8)> = anchors.iter().map(|&i| (i, plain_at[i].unwrap())).collect();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let t0 = Instant::now();
    let setup = selfkey_setup();
    let configs = setup.route_orders.len() as u64 * setup.tabs.len() as u64;
    let mut variant_counts = [0usize; 4];
    for l in &setup.route_labels {
        variant_counts[variant_index(l)] += 1;
    }
    println!(
        "routes {} (base {}, inverse {}, reversed {}, inverse-reversed {}); tableau configs {}; total {}",
        setup.route_orders.len(),
        variant_counts[0],
        variant_counts[1],
        variant_counts[2],
        variant_counts[3],
        setup.tabs.len(),
        configs
    );
    let scan = selfkey_scan(&setup, &ct, &anc, 200, threads);
    println!("K4 hist {:?}; best {} ({:.1}s)", scan.hist, scan.best, t0.elapsed().as_secs_f64());
    let tail = binom_tail(24, 1.0 / 26.0);
    let expected: Vec<f64> = tail.iter().map(|t| t * configs as f64).collect();
    let ex: Vec<Value> = scan
        .best_examples
        .iter()
        .map(|&(ri, ti)| json!({"route": setup.route_labels[ri], "tableau": setup.labels[ti]}))
        .collect();
    // Decrypt the first best example fully, for the record.
    let best_decrypt = scan.best_examples.first().map(|&(ri, ti)| {
        let (ppos, cpos, _korder, kpos, sign) = setup.tabs[ti];
        let mut porder = [0u8; 26];
        for l in 0..26 {
            porder[ppos[l] as usize] = l as u8;
        }
        let order = &setup.route_orders[ri];
        (0..N)
            .map(|i| (b'A' + porder[sign.plain(kpos[ct[order[i]] as usize], cpos[ct[i] as usize]) as usize]) as char)
            .collect::<String>()
    });
    // Shuffle null.
    let mut nullv = Vec::new();
    for seed in 1..=shuffles {
        let sct = shuffled(&ct, seed);
        let s = selfkey_scan(&setup, &sct, &anc, 1, threads);
        nullv.push(json!({"seed": seed, "best": s.best, "full": s.hist[24], "hist": s.hist.to_vec()}));
        if seed % 20 == 0 {
            println!("shuffle {seed}: best {} ({:.1}s)", s.best, t0.elapsed().as_secs_f64());
        }
    }
    let null_best: Vec<usize> = nullv.iter().map(|v| v["best"].as_u64().unwrap() as usize).collect();
    let ge = null_best.iter().filter(|&&b| b >= scan.best).count();
    // Count of configs at >= best: compare with shuffle
    let at_least = |h: &[u64], m: usize| h[m..].iter().sum::<u64>();
    let k4_ge_best = at_least(&scan.hist, scan.best);
    let null_ge: Vec<u64> = nullv
        .iter()
        .map(|v| {
            let h: Vec<u64> = v["hist"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect();
            at_least(&h, scan.best)
        })
        .collect();
    let v = json!({
        "route_max_width": ROUTE_WIDTH,
        "routes": setup.route_orders.len(),
        "route_variant_counts": {"base": variant_counts[0], "inverse": variant_counts[1], "reversed": variant_counts[2], "inverse_reversed": variant_counts[3]},
        "tableau_key_configs": setup.tabs.len(),
        "configs": configs,
        "full_match_configs": scan.hist[24],
        "expected_full_by_chance": configs as f64 * (1.0f64 / 26.0).powi(24),
        "histogram": scan.hist.to_vec(),
        "expected_at_least_m_by_binomial": expected,
        "best_partial": scan.best,
        "best_partial_by_route_variant": {"base": scan.best_by_variant[0], "inverse": scan.best_by_variant[1], "reversed": scan.best_by_variant[2], "inverse_reversed": scan.best_by_variant[3]},
        "configs_at_best": k4_ge_best,
        "best_examples": ex,
        "first_best_example_decryption": best_decrypt,
        "shuffles": shuffles,
        "shuffle_best": null_best,
        "shuffle_best_at_or_above_k4": ge,
        "shuffle_configs_at_or_above_k4_best": null_ge,
        "shuffle_histograms": nullv.iter().map(|v| v["hist"].clone()).collect::<Vec<_>>(),
        "shuffle_full_match_total": nullv.iter().map(|v| v["full"].as_u64().unwrap()).sum::<u64>(),
        "elapsed_seconds": t0.elapsed().as_secs_f64(),
    });
    std::fs::write(out, serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

fn run_crosscheck(out: &str, shuffles: u64, budget26: u64) {
    let (ct, plain_at) = k4();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let seeds: Vec<u64> = (0..=shuffles).collect();
    let chunk = seeds.len().div_ceil(threads).max(1);
    let parts: Vec<(u64, u64, u64, u64, u64, Vec<Value>)> = std::thread::scope(|sc| {
        let hs: Vec<_> = seeds
            .chunks(chunk)
            .map(|cs| {
                let (ct, plain_at) = (&ct, &plain_at);
                sc.spawn(move || {
                    let (mut agree, mut disagree, mut dfs_u, mut crt_u, mut maxn) = (0u64, 0u64, 0u64, 0u64, 0u64);
                    let mut rows = Vec::new();
                    for &seed in cs {
                        let sct = if seed == 0 { ct.clone() } else { shuffled(ct, seed) };
                        for variant in Variant::ALL {
                            for sign in Sign::ALL {
                                for lag in 1..=MAX_LAG {
                                    let a = score_cell(variant, sign, lag, &sct, plain_at, 2_000_000_000);
                                    let b = score_cell_dfs26(variant, sign, lag, &sct, plain_at, budget26);
                                    maxn = maxn.max(a.nodes);
                                    if a.status == Status::Budget { crt_u += 1; }
                                    if b.status == Status::Budget { dfs_u += 1; continue; }
                                    if a.status == Status::Budget { continue; }
                                    if a.status == b.status { agree += 1; } else {
                                        disagree += 1;
                                        rows.push(json!({"seed": seed, "cell": variant.id(), "sign": sign_label(sign), "lag": lag, "crt": status_str(a.status), "dfs26": status_str(b.status)}));
                                    }
                                }
                            }
                        }
                    }
                    (agree, disagree, dfs_u, crt_u, maxn, rows)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let (mut agree, mut disagree, mut dfs_undecided, mut crt_undecided, mut max_crt_nodes) = (0, 0, 0, 0, 0);
    let mut rows = Vec::new();
    for p in parts {
        agree += p.0;
        disagree += p.1;
        dfs_undecided += p.2;
        crt_undecided += p.3;
        max_crt_nodes = max_crt_nodes.max(p.4);
        rows.extend(p.5);
    }
    println!("crosscheck seeds 0..={shuffles}: agree {agree}, disagree {disagree}, dfs26 undecided {dfs_undecided} (budget {budget26}), crt undecided {crt_undecided}, max crt nodes {max_crt_nodes}");
    let v = json!({"seeds": format!("0 (K4) and 1..={shuffles}"), "agree": agree, "disagree": disagree, "dfs26_budget": budget26, "dfs26_undecided": dfs_undecided, "crt_undecided": crt_undecided, "max_crt_nodes": max_crt_nodes, "disagreements": rows});
    std::fs::write(out, serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

fn run_dump_shuffles(out: &str, shuffles: u64) {
    let (ct, _) = k4();
    let v: Vec<Value> = (1..=shuffles)
        .map(|seed| json!({"seed": seed, "ciphertext": shuffled(&ct, seed).iter().map(|&x| (b'A' + x) as char).collect::<String>()}))
        .collect();
    std::fs::write(out, serde_json::to_string_pretty(&json!({"rng": "ChaCha8Rng::seed_from_u64(seed) + SliceRandom::shuffle (rand 0.9)", "shuffles": v})).unwrap()).unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("control") => run_control(&args[2]),
        Some("autokey") => run_autokey(&args[2], args[3].parse().unwrap(), args[4].parse().unwrap()),
        Some("selfkey") => run_selfkey(&args[2], args[3].parse().unwrap()),
        Some("dump-shuffles") => run_dump_shuffles(&args[2], args[3].parse().unwrap()),
        Some("crosscheck") => run_crosscheck(&args[2], args[3].parse().unwrap(), args[4].parse().unwrap()),
        _ => eprintln!("usage: h1004 control|autokey|selfkey ..."),
    }
}
