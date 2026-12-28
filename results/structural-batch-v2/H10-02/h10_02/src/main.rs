//! H10-02: linear-recurrence keys with arbitrary coefficients, scored on the
//! 4,107 registered tableaux (structural batch v2 preregistration).
//!
//! For each tableau the implied key at the 24 public anchors must satisfy
//!   k[i] = a_1 k[i-1] + ... + a_r k[i-r] + b   (mod m)
//! Primary model ("within"): equations only where i-r and i lie in the same
//! anchor run, coefficients shared by both runs. Secondary ("single"): one
//! stream, run 1 propagated through the 29-position gap into run 2.
//! m = 26 is decided over GF(2) and GF(13) (CRT); m = 10 (keys <= 9 at every
//! anchor) over GF(2) and GF(5). Linear: b = 0. Affine: b free.

use kryptos_k4::data::K4_CIPHERTEXT;
use kryptos_k4::eliminate::{Sign, registered_alphabets};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde_json::{Value, json};
use std::time::Instant;

const N: usize = 97;
const PT_ANCHORS: &[u8] = b"EASTNORTHEASTBERLINCLOCK";
/// (offset into the 24-anchor array, length) for the two runs.
const RUNS: [(usize, usize); 2] = [(0, 13), (13, 11)];
/// Budget on coefficient vectors enumerated per prime in the single-stream model.
const SINGLE_BUDGET: u64 = 13u64.pow(7);

fn anchor_positions() -> [usize; 24] {
    let mut p = [0usize; 24];
    for j in 0..13 {
        p[j] = 21 + j;
    }
    for j in 0..11 {
        p[13 + j] = 63 + j;
    }
    p
}

#[derive(Clone)]
struct Tab {
    pidx: [u8; 26],
    plet: [u8; 26],
    cidx: [u8; 26],
    clet: [u8; 26],
    sign: Sign,
    sign_name: &'static str,
    plabel: String,
    clabel: String,
}

impl Tab {
    fn key(&self, p: u8, c: u8) -> u8 {
        self.sign.key(self.pidx[p as usize], self.cidx[c as usize])
    }
    fn enc(&self, p: u8, k: u8) -> u8 {
        let pi = self.pidx[p as usize] as u32;
        let k = k as u32 % 26;
        let ci = match self.sign {
            Sign::Vigenere => (pi + k) % 26,
            Sign::Beaufort => (k + 26 - pi) % 26,
            Sign::VariantBeaufort => (pi + 26 - k) % 26,
        };
        let c = self.clet[ci as usize];
        debug_assert_eq!(self.key(p, c) as u32, k);
        c
    }
    fn dec(&self, k: u8, c: u8) -> u8 {
        self.plet[self.sign.plain(k % 26, self.cidx[c as usize]) as usize]
    }
    fn label(&self) -> String {
        format!("{} pt={} ct={}", self.sign_name, self.plabel, self.clabel)
    }
}

fn tableaux() -> Vec<Tab> {
    let alphs = registered_alphabets();
    let orders: Vec<(String, [u8; 26])> = alphs
        .iter()
        .map(|a| {
            let mut o = [0u8; 26];
            for (i, b) in a.symbols().bytes().enumerate() {
                o[i] = b - b'A';
            }
            (a.label.clone(), o)
        })
        .collect();
    let mut out = Vec::new();
    // Same loop order as eliminate::all_tableaux: plain, cipher, sign.
    for (pl, po) in &orders {
        for (cl, co) in &orders {
            for sign in Sign::ALL {
                let mut pidx = [0u8; 26];
                let mut cidx = [0u8; 26];
                for i in 0..26 {
                    pidx[po[i] as usize] = i as u8;
                    cidx[co[i] as usize] = i as u8;
                }
                let sign_name = match sign {
                    Sign::Vigenere => "vigenere",
                    Sign::Beaufort => "beaufort",
                    Sign::VariantBeaufort => "variant-beaufort",
                };
                out.push(Tab {
                    pidx,
                    plet: *po,
                    cidx,
                    clet: *co,
                    sign,
                    sign_name,
                    plabel: pl.clone(),
                    clabel: cl.clone(),
                });
            }
        }
    }
    out
}

fn inv_mod(a: u32, p: u32) -> u32 {
    (1..p).find(|x| a * x % p == 1).expect("unit")
}

/// Row-reduce rows[0..cnt] (n coefficients, rhs at column n) mod prime p in place.
/// Returns None if inconsistent, else the pivot columns (rows[0..rank] in RREF).
fn rref(rows: &mut [[u32; 9]], cnt: usize, n: usize, p: u32) -> Option<Vec<usize>> {
    let mut rank = 0;
    let mut pivots = Vec::with_capacity(n);
    for col in 0..n {
        if rank == cnt {
            break;
        }
        let Some(sel) = (rank..cnt).find(|&i| rows[i][col] != 0) else {
            continue;
        };
        rows.swap(rank, sel);
        let inv = inv_mod(rows[rank][col], p);
        for j in 0..=n {
            rows[rank][j] = rows[rank][j] * inv % p;
        }
        for i in 0..cnt {
            if i != rank && rows[i][col] != 0 {
                let f = p - rows[i][col];
                for j in 0..=n {
                    rows[i][j] = (rows[i][j] + f * rows[rank][j]) % p;
                }
            }
        }
        pivots.push(col);
        rank += 1;
    }
    for i in rank..cnt {
        if rows[i][n] != 0 {
            return None;
        }
    }
    Some(pivots)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Model {
    Within,
    Single,
}

#[derive(Clone, Copy, Debug)]
struct Cell {
    m: u32,
    r: usize,
    affine: bool,
    model: Model,
}

impl Cell {
    fn primes(&self) -> [u32; 2] {
        if self.m == 26 { [2, 13] } else { [2, 5] }
    }
    fn n(&self) -> usize {
        self.r + self.affine as usize
    }
    fn name(&self) -> String {
        format!(
            "m{}-r{}-{}-{}",
            self.m,
            self.r,
            if self.affine { "affine" } else { "linear" },
            match self.model {
                Model::Within => "within",
                Model::Single => "single",
            }
        )
    }
}

fn cells() -> Vec<Cell> {
    let mut v = Vec::new();
    for model in [Model::Within, Model::Single] {
        for m in [26u32, 10] {
            for r in 1..=7 {
                for affine in [false, true] {
                    v.push(Cell { m, r, affine, model });
                }
            }
        }
    }
    v
}

/// Build recurrence equations for the given runs, reduced mod p.
fn build_rows(keys: &[u8; 24], r: usize, affine: bool, p: u32, runs: &[(usize, usize)], buf: &mut [[u32; 9]; 24]) -> usize {
    let n = r + affine as usize;
    let mut cnt = 0;
    for &(s, len) in runs {
        for t in r..len {
            let i = s + t;
            let row = &mut buf[cnt];
            *row = [0; 9];
            for j in 1..=r {
                row[j - 1] = keys[i - j] as u32 % p;
            }
            if affine {
                row[r] = 1;
            }
            row[n] = keys[i] as u32 % p;
            cnt += 1;
        }
    }
    cnt
}

#[derive(Clone, Debug, Default)]
struct Fit {
    fit: bool,
    undecided: bool,
    /// Per prime: number of coefficient vectors mod p that fit (within: p^(n-rank)).
    per_prime_solutions: Vec<u64>,
    /// Per prime: the fitting coefficient vectors (only collected when requested, capped).
    per_prime_vectors: Vec<Vec<Vec<u32>>>,
}

fn digit_ok(cell: &Cell, keys: &[u8; 24]) -> bool {
    cell.m == 26 || keys.iter().all(|&k| k <= 9)
}

fn fit_within(cell: &Cell, keys: &[u8; 24], collect: bool) -> Fit {
    let mut f = Fit::default();
    if !digit_ok(cell, keys) {
        return f;
    }
    let n = cell.n();
    let mut buf = [[0u32; 9]; 24];
    for p in cell.primes() {
        let cnt = build_rows(keys, cell.r, cell.affine, p, &RUNS, &mut buf);
        match rref(&mut buf, cnt, n, p) {
            None => return Fit::default(),
            Some(piv) => {
                let free = n - piv.len();
                f.per_prime_solutions.push((p as u64).pow(free as u32));
                if collect {
                    if free == 0 {
                        let mut x = vec![0u32; n];
                        for (row, &pc) in piv.iter().enumerate() {
                            x[pc] = buf[row][n];
                        }
                        f.per_prime_vectors.push(vec![x]);
                    } else {
                        f.per_prime_vectors.push(vec![]);
                    }
                }
            }
        }
    }
    f.fit = true;
    f
}

fn fit_single(cell: &Cell, keys: &[u8; 24], collect: bool) -> Fit {
    let mut f = Fit::default();
    if !digit_ok(cell, keys) {
        return f;
    }
    let n = cell.n();
    let r = cell.r;
    let mut buf = [[0u32; 9]; 24];
    for p in cell.primes() {
        let cnt = build_rows(keys, r, cell.affine, p, &RUNS[..1], &mut buf);
        let Some(piv) = rref(&mut buf, cnt, n, p) else {
            return Fit::default();
        };
        let free_cols: Vec<usize> = (0..n).filter(|c| !piv.contains(c)).collect();
        let total = (p as u64).pow(free_cols.len() as u32);
        if total > SINGLE_BUDGET {
            return Fit { undecided: true, ..Fit::default() };
        }
        let km: Vec<u32> = keys.iter().map(|&k| k as u32 % p).collect();
        let mut assign = vec![0u32; free_cols.len()];
        let mut x = vec![0u32; n];
        let mut seq = [0u32; 53];
        seq[..13].copy_from_slice(&km[..13]);
        let mut passing = 0u64;
        let mut vecs = Vec::new();
        for _ in 0..total {
            for (k, &fc) in free_cols.iter().enumerate() {
                x[fc] = assign[k];
            }
            for (row, &pc) in piv.iter().enumerate() {
                let mut v = buf[row][n];
                for &fc in &free_cols {
                    v = (v + (p - buf[row][fc]) * x[fc]) % p;
                }
                x[pc] = v;
            }
            let b = if cell.affine { x[r] } else { 0 };
            let mut ok = true;
            for t in 13..53 {
                let mut v = b;
                for j in 1..=r {
                    v += x[j - 1] * seq[t - j];
                }
                let v = v % p;
                seq[t] = v;
                if t >= 42 && v != km[13 + t - 42] {
                    ok = false;
                    break;
                }
            }
            if ok {
                passing += 1;
                if collect && vecs.len() < 2000 {
                    vecs.push(x.clone());
                }
                if !collect {
                    break;
                }
            }
            // mixed-radix increment
            for a in assign.iter_mut() {
                *a += 1;
                if *a < p {
                    break;
                }
                *a = 0;
            }
        }
        if passing == 0 {
            return Fit::default();
        }
        f.per_prime_solutions.push(passing);
        if collect {
            f.per_prime_vectors.push(vecs);
        }
    }
    f.fit = true;
    f
}

fn fit(cell: &Cell, keys: &[u8; 24], collect: bool) -> Fit {
    match cell.model {
        Model::Within => fit_within(cell, keys, collect),
        Model::Single => fit_single(cell, keys, collect),
    }
}

fn implied_keys(tabs: &[Tab], ct_anchor: &[u8; 24], pt_anchor: &[u8; 24]) -> Vec<[u8; 24]> {
    tabs.iter()
        .map(|t| {
            let mut k = [0u8; 24];
            for j in 0..24 {
                k[j] = t.key(pt_anchor[j], ct_anchor[j]);
            }
            k
        })
        .collect()
}

/// Count fitting tableaux per cell. Returns (fits, undecided) per cell.
fn count_cells(cells: &[Cell], keys: &[[u8; 24]]) -> Vec<(usize, usize)> {
    cells
        .iter()
        .map(|c| {
            let mut fits = 0;
            let mut und = 0;
            for k in keys {
                let f = fit(c, k, false);
                if f.fit {
                    fits += 1;
                }
                if f.undecided {
                    und += 1;
                }
            }
            (fits, und)
        })
        .collect()
}

fn crt(cell: &Cell, residues: &[u32; 2]) -> u32 {
    let [p, q] = cell.primes();
    (0..cell.m).find(|v| v % p == residues[0] && v % q == residues[1]).unwrap()
}

fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// Extend a key stream mod m from known values using coefficient vector x (len n).
fn extend(cell: &Cell, x: &[u32], key: &mut [Option<u32>; N], forward_from: &[(usize, usize)], backward_from: Option<usize>) {
    let m = cell.m;
    let r = cell.r;
    let b = if cell.affine { x[r] } else { 0 };
    for &(start, end) in forward_from {
        for i in start..end {
            if key[i].is_some() {
                continue;
            }
            let mut v = b;
            for j in 1..=r {
                v += x[j - 1] * key[i - j].unwrap();
            }
            key[i] = Some(v % m);
        }
    }
    if let Some(first) = backward_from {
        let ar = x[r - 1];
        if gcd(ar, m) != 1 {
            return;
        }
        let inv = (1..m).find(|y| ar * y % m == 1).unwrap();
        // k[t] = inv * (k[t+r] - b - sum_{j=1}^{r-1} a_j k[t+r-j]), for t = first-1 down to 0.
        for tgt in (0..first).rev() {
            let i = tgt + r;
            let mut v = key[i].unwrap() + m - b;
            for j in 1..r {
                v += m - (x[j - 1] * key[i - j].unwrap()) % m;
            }
            key[tgt] = Some(v % m * inv % m);
        }
    }
}

fn k4_details(cell: &Cell, tabs: &[Tab], keys: &[[u8; 24]], ct: &[u8]) -> Vec<Value> {
    let pos = anchor_positions();
    let mut out = Vec::new();
    for (ti, k) in keys.iter().enumerate() {
        let f = fit(cell, k, true);
        if !f.fit {
            continue;
        }
        let total: u64 = f.per_prime_solutions.iter().product();
        let mut entry = json!({
            "tableau_index": ti,
            "tableau": tabs[ti].label(),
            "implied_key_24": k.iter().map(|&v| v as u32).collect::<Vec<_>>(),
            "coefficient_solutions_mod_m": total,
            "per_prime_solutions": f.per_prime_solutions,
        });
        if total == 1 && f.per_prime_vectors.len() == 2 {
            let n = cell.n();
            let x: Vec<u32> = (0..n)
                .map(|j| crt(cell, &[f.per_prime_vectors[0][0][j], f.per_prime_vectors[1][0][j]]))
                .collect();
            let mut key: [Option<u32>; N] = [None; N];
            for j in 0..24 {
                key[pos[j]] = Some(k[j] as u32);
            }
            match cell.model {
                Model::Within => extend(cell, &x, &mut key, &[(74, N)], Some(21)),
                Model::Single => extend(cell, &x, &mut key, &[(34, 63), (74, N)], Some(21)),
            }
            // Re-check: the extended stream must reproduce the anchors (single: across the gap).
            let mut dec = String::new();
            for i in 0..N {
                match key[i] {
                    Some(v) => dec.push((b'A' + tabs[ti].dec(v as u8, ct[i])) as char),
                    None => dec.push('?'),
                }
            }
            let anchors_ok = (0..24).all(|j| dec.as_bytes()[pos[j]] == PT_ANCHORS[j]);
            entry["coefficients_a1_to_ar_then_b"] = json!(x);
            entry["decryption_where_key_determined"] = json!(dec);
            entry["anchors_reproduced_by_extension"] = json!(anchors_ok);
        }
        out.push(entry);
    }
    out
}

/// Brute-force check of the within/single decision for small r over all
/// coefficient vectors mod m (independent of the Gaussian elimination code).
fn brute(cell: &Cell, keys: &[u8; 24]) -> bool {
    if !digit_ok(cell, keys) {
        return false;
    }
    let n = cell.n();
    let m = cell.m;
    let total = (m as u64).pow(n as u32);
    let mut x = vec![0u32; n];
    for idx in 0..total {
        let mut t = idx;
        for j in 0..n {
            x[j] = (t % m as u64) as u32;
            t /= m as u64;
        }
        let b = if cell.affine { x[cell.r] } else { 0 };
        let r = cell.r;
        let ok = match cell.model {
            Model::Within => RUNS.iter().all(|&(s, len)| {
                (r..len).all(|t| {
                    let i = s + t;
                    let mut v = b;
                    for j in 1..=r {
                        v += x[j - 1] * keys[i - j] as u32;
                    }
                    v % m == keys[i] as u32
                })
            }),
            Model::Single => {
                let mut seq = [0u32; 53];
                for j in 0..13 {
                    seq[j] = keys[j] as u32;
                }
                let mut good = (r..13).all(|t| {
                    let mut v = b;
                    for j in 1..=r {
                        v += x[j - 1] * seq[t - j];
                    }
                    v % m == seq[t]
                });
                if good {
                    for t in 13..53 {
                        let mut v = b;
                        for j in 1..=r {
                            v += x[j - 1] * seq[t - j];
                        }
                        seq[t] = v % m;
                        if t >= 42 && seq[t] != keys[13 + t - 42] as u32 {
                            good = false;
                            break;
                        }
                    }
                }
                good
            }
        };
        if ok {
            return true;
        }
    }
    false
}

fn shuffled_ct(seed: u64, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    v.shuffle(&mut rng);
    v
}

fn anchors_from(ct: &[u8]) -> [u8; 24] {
    let pos = anchor_positions();
    let mut a = [0u8; 24];
    for j in 0..24 {
        a[j] = ct[pos[j]];
    }
    a
}

/// One planted synthetic encryption of random plaintext for `cell`.
/// Returns (planted tableau index, anchor ciphertext, anchor plaintext).
fn plant(cell: &Cell, tabs: &[Tab], rng: &mut ChaCha8Rng) -> (usize, [u8; 24], [u8; 24]) {
    let pos = anchor_positions();
    let m = cell.m;
    let r = cell.r;
    let ti = rng.random_range(0..tabs.len());
    let tab = &tabs[ti];
    let a: Vec<u32> = (0..r).map(|_| rng.random_range(0..m)).collect();
    let b: u32 = if cell.affine { rng.random_range(0..m) } else { 0 };
    let mut key = vec![0u32; N];
    // Seed state at 0..r, recurrence forward. Within-run model: the gap
    // 34..62 is random and run 2 is reseeded at 63..63+r (any gap or nulls).
    for i in 0..N {
        let reseed_run2 = cell.model == Model::Within && (63..63 + r).contains(&i);
        let gap = cell.model == Model::Within && (34..63).contains(&i);
        key[i] = if i < r || reseed_run2 || gap {
            rng.random_range(0..m)
        } else {
            let mut v = b;
            for j in 1..=r {
                v += a[j - 1] * key[i - j];
            }
            v % m
        };
    }
    let pt: Vec<u8> = (0..N).map(|_| rng.random_range(0..26u8)).collect();
    let ct: Vec<u8> = (0..N).map(|i| tab.enc(pt[i], key[i] as u8)).collect();
    let mut pa = [0u8; 24];
    for j in 0..24 {
        pa[j] = pt[pos[j]];
    }
    (ti, anchors_from(&ct), pa)
}

fn planted_control(cells: &[Cell], tabs: &[Tab], trials: usize, seed: u64) -> Vec<Value> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut out = Vec::new();
    for cell in cells {
        let mut accepted = 0;
        let mut other_fits: u64 = 0;
        let mut other_total: u64 = 0;
        let mut undecided = 0;
        for _ in 0..trials {
            let (ti, ca, pa) = plant(cell, tabs, &mut rng);
            let keys = implied_keys(tabs, &ca, &pa);
            for (i, k) in keys.iter().enumerate() {
                let f = fit(cell, k, false);
                if f.undecided {
                    undecided += 1;
                }
                if i == ti {
                    if f.fit {
                        accepted += 1;
                    }
                } else {
                    other_total += 1;
                    if f.fit {
                        other_fits += 1;
                    }
                }
            }
        }
        out.push(json!({
            "cell": cell.name(),
            "trials": trials,
            "planted_accepted": accepted,
            "other_tableaux_fit_rate": other_fits as f64 / other_total as f64,
            "other_tableaux_fit": other_fits,
            "other_tableaux_total": other_total,
            "undecided": undecided,
        }));
    }
    out
}

fn main() {
    let t0 = Instant::now();
    let args: Vec<String> = std::env::args().collect();
    let out_path = args.get(1).cloned().unwrap_or_else(|| "result_raw.json".into());
    let shuffles: u64 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(200);
    let trials: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(40);

    let tabs = tableaux();
    assert_eq!(tabs.len(), 4107, "37 x 37 x 3 tableaux");
    let ct: Vec<u8> = K4_CIPHERTEXT.bytes().map(|b| b - b'A').collect();
    assert_eq!(ct.len(), N);
    let given = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
    assert_eq!(K4_CIPHERTEXT, given);
    let mut pt_anchor = [0u8; 24];
    for j in 0..24 {
        pt_anchor[j] = PT_ANCHORS[j] - b'A';
    }
    // Cross-check the anchors against the repo's anchor list.
    let repo_anchors = kryptos_k4::eliminate::anchor_letters();
    let pos = anchor_positions();
    assert_eq!(repo_anchors.len(), 24);
    for (j, a) in repo_anchors.iter().enumerate() {
        assert_eq!(a.position, pos[j]);
        assert_eq!(a.plain, pt_anchor[j]);
        assert_eq!(a.cipher, ct[pos[j]]);
    }
    let cells = cells();

    // 1. Solver cross-check: brute force over all coefficient vectors for small n.
    eprintln!("[{:?}] brute-force cross-check", t0.elapsed());
    let mut brute_report = Vec::new();
    let mut brute_mismatch = 0;
    let check_texts: Vec<(String, Vec<u8>)> = std::iter::once(("k4".to_string(), ct.clone()))
        .chain((1..=3).map(|s| (format!("shuffle-{s}"), shuffled_ct(s, &ct))))
        .collect();
    let small = |c: &&Cell| c.n() <= 3 && c.m == 26 || c.n() <= 4 && c.m == 10;
    let mut brng = ChaCha8Rng::seed_from_u64(777);
    let mut texts: Vec<(String, [u8; 24], [u8; 24], Option<Cell>)> = check_texts
        .iter()
        .map(|(n, t)| (n.clone(), anchors_from(t), pt_anchor, None))
        .collect();
    for cell in cells.iter().filter(small) {
        for t in 0..3 {
            let (ti, ca, pa) = plant(cell, &tabs, &mut brng);
            texts.push((format!("planted-{}-{}-tab{}", cell.name(), t, ti), ca, pa, Some(*cell)));
        }
    }
    for (name, ca, pa, only) in &texts {
        let keys = implied_keys(&tabs, ca, pa);
        for cell in cells.iter().filter(small).filter(|c| only.is_none() || only.unwrap().name() == c.name()) {
            // r=3 linear m=26 (n=3): 17,576 vectors; all tableaux.
            let mut fast = 0;
            let mut slow = 0;
            for k in &keys {
                let a = fit(cell, k, false).fit;
                let b = brute(cell, k);
                fast += a as usize;
                slow += b as usize;
                if a != b {
                    brute_mismatch += 1;
                }
            }
            brute_report.push(json!({"text": name, "cell": cell.name(), "gauss_fits": fast, "brute_fits": slow}));
        }
    }
    eprintln!("[{:?}] brute mismatches: {}", t0.elapsed(), brute_mismatch);

    // 2. Planted control.
    eprintln!("[{:?}] planted control", t0.elapsed());
    let control = planted_control(&cells, &tabs, trials, 20261228);
    let control_ok = control.iter().all(|c| c["planted_accepted"] == c["trials"]);
    eprintln!("[{:?}] control ok = {}", t0.elapsed(), control_ok);

    // 3. K4.
    let k4_keys = implied_keys(&tabs, &anchors_from(&ct), &pt_anchor);
    let k4_counts = count_cells(&cells, &k4_keys);
    let digit_tableaux = k4_keys.iter().filter(|k| k.iter().all(|&v| v <= 9)).count();
    let max_digit_anchors = k4_keys.iter().map(|k| k.iter().filter(|&&v| v <= 9).count()).max().unwrap();
    // Vigenere vs variant symmetry check per cell.
    let sign_split: Vec<Value> = cells
        .iter()
        .map(|c| {
            let mut s = [0usize; 3];
            for (i, k) in k4_keys.iter().enumerate() {
                if fit(c, k, false).fit {
                    s[i % 3] += 1;
                }
            }
            json!({"cell": c.name(), "vigenere": s[0], "beaufort": s[1], "variant_beaufort": s[2]})
        })
        .collect();
    let details: Vec<Value> = cells
        .iter()
        .zip(&k4_counts)
        .filter(|(_, (f, _))| *f > 0)
        .map(|(c, _)| json!({"cell": c.name(), "fits": k4_details(c, &tabs, &k4_keys, &ct)}))
        .collect();
    eprintln!("[{:?}] k4 done", t0.elapsed());

    // 4. Shuffle null, seeds 1..=shuffles, parallel.
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let seeds: Vec<u64> = (1..=shuffles).collect();
    let chunks: Vec<Vec<u64>> = seeds.chunks(seeds.len().div_ceil(threads).max(1)).map(|c| c.to_vec()).collect();
    let mut null: Vec<(u64, Vec<(usize, usize)>)> = std::thread::scope(|sc| {
        let hs: Vec<_> = chunks
            .iter()
            .map(|chunk| {
                let tabs = &tabs;
                let ct = &ct;
                let cells = &cells;
                let pt_anchor = &pt_anchor;
                sc.spawn(move || {
                    chunk
                        .iter()
                        .map(|&s| {
                            let sh = shuffled_ct(s, ct);
                            let keys = implied_keys(tabs, &anchors_from(&sh), pt_anchor);
                            (s, count_cells(cells, &keys))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    null.sort_by_key(|x| x.0);
    eprintln!("[{:?}] null done", t0.elapsed());

    let mut cell_rows = Vec::new();
    for (ci, cell) in cells.iter().enumerate() {
        let k4 = k4_counts[ci].0;
        let nulls: Vec<usize> = null.iter().map(|(_, v)| v[ci].0).collect();
        let null_und: usize = null.iter().map(|(_, v)| v[ci].1).sum();
        let ge = nulls.iter().filter(|&&x| x >= k4).count();
        let mean = nulls.iter().sum::<usize>() as f64 / nulls.len() as f64;
        let var = nulls.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / (nulls.len() as f64 - 1.0).max(1.0);
        let eq_per_run: Vec<usize> = RUNS.iter().map(|&(_, l)| l - cell.r).collect();
        cell_rows.push(json!({
            "cell": cell.name(),
            "m": cell.m, "r": cell.r, "affine": cell.affine,
            "model": match cell.model { Model::Within => "within-run (primary)", Model::Single => "single-stream (secondary)" },
            "unknowns": cell.n(),
            "equations_run1_run2": if cell.model == Model::Within { json!(eq_per_run) } else { json!([eq_per_run[0], "propagated: 11 checks after a 29-step gap"]) },
            "k4_fits": k4,
            "k4_undecided": k4_counts[ci].1,
            "verdict": if k4_counts[ci].1 > 0 { "undecided" } else if k4 == 0 { "impossible" } else { "solvable" },
            "null_counts": nulls,
            "null_undecided_total": null_und,
            "null_mean": mean,
            "null_sd": var.sqrt(),
            "null_max": nulls.iter().max(),
            "null_ge_k4": ge,
            "p_value_plus_one": (ge as f64 + 1.0) / (nulls.len() as f64 + 1.0),
            "p_value_raw": ge as f64 / nulls.len() as f64,
        }));
    }

    let out = json!({
        "hypothesis": "H10-02",
        "tableaux": tabs.len(),
        "shuffles": shuffles,
        "shuffle_method": "ChaCha8Rng::seed_from_u64(seed), SliceRandom::shuffle of the 97 K4 ciphertext letters, seeds 1..=shuffles",
        "single_stream_budget_per_prime": SINGLE_BUDGET,
        "brute_force_crosscheck": {"mismatches": brute_mismatch, "rows": brute_report},
        "planted_control": {"all_planted_accepted": control_ok, "trials_per_cell": trials, "seed": 20261228, "rows": control},
        "k4": {
            "tableaux_with_all_24_keys_le_9": digit_tableaux,
            "max_anchors_with_key_le_9_on_one_tableau": max_digit_anchors,
            "sign_split": sign_split,
            "fit_details": details,
        },
        "cells": cell_rows,
        "elapsed_seconds": t0.elapsed().as_secs_f64(),
    });
    std::fs::write(&out_path, serde_json::to_string_pretty(&out).unwrap()).unwrap();
    eprintln!("[{:?}] wrote {}", t0.elapsed(), out_path);
}
