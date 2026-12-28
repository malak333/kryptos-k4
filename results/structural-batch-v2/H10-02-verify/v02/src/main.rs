// Independent verifier for H10-02 (linear-recurrence keys with arbitrary coefficients).
// Written from the preregistration text only; no repo code is used.
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::env;

const CT: &str = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
const KEYWORDS: [&str; 36] = [
    "KRYPTOS", "PALIMPSEST", "ABSCISSA", "IQLUSION", "UNDERGRUUND", "DIGETAL", "SHADOW", "LUCID",
    "MEMORY", "INVISIBLE", "LAYERTWO", "SANBORN", "SCHEIDT", "LANGLEY", "BERLIN", "CLOCK",
    "BERLINCLOCK", "WORLDCLOCK", "WELTZEITUHR", "URANIA", "ALEXANDERPLATZ", "MENGENLEHREUHR",
    "NORTHEAST", "EASTNORTHEAST", "COMPASS", "LODESTONE", "MAGNETIC", "EGYPT", "CAIRO", "GIZA",
    "PYRAMID", "TUTANKHAMUN", "CARTER", "HOWARDCARTER", "BERLINWALL", "ENIGMA",
];
const SIGNS: [&str; 3] = ["vig", "beau", "var"];

#[derive(Clone)]
struct Alpha {
    name: String,
    order: [u8; 26], // index -> letter
    pos: [u8; 26],   // letter -> index
}

fn mk_alpha(name: &str, kw: &str) -> Alpha {
    let mut order: Vec<u8> = Vec::new();
    for b in kw.bytes().map(|b| b - b'A').chain(0..26u8) {
        if !order.contains(&b) {
            order.push(b);
        }
    }
    let mut o = [0u8; 26];
    let mut p = [0u8; 26];
    for (i, &l) in order.iter().enumerate() {
        o[i] = l;
        p[l as usize] = i as u8;
    }
    Alpha { name: name.to_string(), order: o, pos: p }
}

fn alphabets() -> Vec<Alpha> {
    let mut v = vec![mk_alpha("standard", "")];
    for kw in KEYWORDS.iter() {
        let a = mk_alpha(&kw.to_lowercase(), kw);
        if !v.iter().any(|x| x.order == a.order) {
            v.push(a);
        }
    }
    v
}

#[derive(Clone, Copy)]
struct Tab {
    p: usize,
    c: usize,
    s: usize,
}

fn tableaux(n: usize) -> Vec<Tab> {
    let mut t = Vec::new();
    for p in 0..n {
        for c in 0..n {
            for s in 0..3 {
                t.push(Tab { p, c, s });
            }
        }
    }
    t
}

// key index from plaintext index P and ciphertext index C
fn keyof(s: usize, p: u8, c: u8) -> u8 {
    let (p, c) = (p as i32, c as i32);
    (match s {
        0 => c - p,
        1 => c + p,
        _ => p - c,
    })
    .rem_euclid(26) as u8
}
// ciphertext index from P and k
fn encof(s: usize, p: u8, k: u8) -> u8 {
    let (p, k) = (p as i32, k as i32);
    (match s {
        0 => p + k,
        1 => k - p,
        _ => p - k,
    })
    .rem_euclid(26) as u8
}
// plaintext index from C and k
fn decof(s: usize, c: u8, k: u8) -> u8 {
    let (c, k) = (c as i32, k as i32);
    (match s {
        0 => c - k,
        1 => k - c,
        _ => c + k,
    })
    .rem_euclid(26) as u8
}

fn anchor_positions() -> Vec<usize> {
    (21..=33).chain(63..=73).collect()
}
fn anchor_plain() -> Vec<u8> {
    "EASTNORTHEASTBERLINCLOCK".bytes().map(|b| b - b'A').collect()
}

fn implied_keys(al: &[Alpha], t: Tab, ct: &[u8], pos: &[usize], pt: &[u8]) -> [u8; 24] {
    let mut k = [0u8; 24];
    for j in 0..24 {
        k[j] = keyof(t.s, al[t.p].pos[pt[j] as usize], al[t.c].pos[ct[pos[j]] as usize]);
    }
    k
}

fn inv(a: u32, p: u32) -> u32 {
    for x in 1..p {
        if a * x % p == 1 {
            return x;
        }
    }
    panic!("no inverse")
}

// Row reduce [A | y] mod p. n unknowns. Returns None if inconsistent, else
// (particular solution, kernel basis).
fn solve(rows: &[Vec<u32>], n: usize, p: u32) -> Option<(Vec<u32>, Vec<Vec<u32>>)> {
    let mut m: Vec<Vec<u32>> = rows.iter().map(|r| r.iter().map(|&x| x % p).collect()).collect();
    let mut pivcols = Vec::new();
    let mut row = 0;
    for col in 0..n {
        let mut piv = None;
        for i in row..m.len() {
            if m[i][col] != 0 {
                piv = Some(i);
                break;
            }
        }
        let Some(pi) = piv else { continue };
        m.swap(row, pi);
        let iv = inv(m[row][col], p);
        for x in m[row].iter_mut() {
            *x = *x * iv % p;
        }
        for i in 0..m.len() {
            if i != row && m[i][col] != 0 {
                let f = m[i][col];
                for j in 0..=n {
                    m[i][j] = (m[i][j] + p * p - f * m[row][j] % p) % p;
                }
            }
        }
        pivcols.push(col);
        row += 1;
        if row == m.len() {
            break;
        }
    }
    for i in row..m.len() {
        if m[i][n] != 0 {
            return None;
        }
    }
    let mut part = vec![0u32; n];
    for (ri, &c) in pivcols.iter().enumerate() {
        part[c] = m[ri][n];
    }
    let free: Vec<usize> = (0..n).filter(|c| !pivcols.contains(c)).collect();
    let mut ker = Vec::new();
    for &f in &free {
        let mut v = vec![0u32; n];
        v[f] = 1;
        for (ri, &c) in pivcols.iter().enumerate() {
            v[c] = (p - m[ri][f]) % p;
        }
        ker.push(v);
    }
    Some((part, ker))
}

// equations of the recurrence inside a sequence: unknowns a_1..a_r [, b]
fn eqs(seq: &[u32], r: usize, aff: bool, out: &mut Vec<Vec<u32>>) {
    for i in r..seq.len() {
        let mut row: Vec<u32> = (1..=r).map(|j| seq[i - j]).collect();
        if aff {
            row.push(1);
        }
        row.push(seq[i]);
        out.push(row);
    }
}

fn primes(m: u32) -> [u32; 2] {
    if m == 26 { [2, 13] } else { [2, 5] }
}

fn digit_ok(k: &[u8; 24]) -> bool {
    k.iter().all(|&x| x <= 9)
}

// within-run: returns Some(number of coefficient solutions mod m) if fits
fn within_fit(k: &[u8; 24], m: u32, r: usize, aff: bool) -> Option<u64> {
    if m == 10 && !digit_ok(k) {
        return None;
    }
    let n = r + aff as usize;
    let mut total: u64 = 1;
    for p in primes(m) {
        let s: Vec<u32> = k.iter().map(|&x| x as u32 % p).collect();
        let mut rows = Vec::new();
        eqs(&s[0..13], r, aff, &mut rows);
        eqs(&s[13..24], r, aff, &mut rows);
        let (_, ker) = solve(&rows, n, p)?;
        total *= (p as u64).pow(ker.len() as u32);
    }
    Some(total)
}

fn propagate_ok(run1: &[u32], run2: &[u32], a: &[u32], r: usize, aff: bool, p: u32) -> bool {
    // positions 21..=73 -> index 0..=52
    let mut s = [0u32; 53];
    s[..13].copy_from_slice(run1);
    let b = if aff { a[r] } else { 0 };
    for i in 13..53 {
        let mut v = b;
        for j in 1..=r {
            v += a[j - 1] * s[i - j];
        }
        s[i] = v % p;
        if i >= 42 && s[i] != run2[i - 42] {
            return false;
        }
    }
    true
}

// single-stream: Ok(true) fit, Ok(false) no fit, Err(()) budget exceeded
fn single_fit(k: &[u8; 24], m: u32, r: usize, aff: bool, budget: u64) -> Result<bool, ()> {
    if m == 10 && !digit_ok(k) {
        return Ok(false);
    }
    let n = r + aff as usize;
    for p in primes(m) {
        let s: Vec<u32> = k.iter().map(|&x| x as u32 % p).collect();
        let mut rows = Vec::new();
        eqs(&s[0..13], r, aff, &mut rows);
        let Some((part, ker)) = solve(&rows, n, p) else { return Ok(false) };
        let d = ker.len() as u32;
        let cnt = (p as u64).pow(d);
        if cnt > budget {
            return Err(());
        }
        let mut found = false;
        let mut coef = vec![0u32; d as usize];
        for idx in 0..cnt {
            let mut x = idx;
            for c in coef.iter_mut() {
                *c = (x % p as u64) as u32;
                x /= p as u64;
            }
            let mut a = part.clone();
            for (ci, v) in coef.iter().zip(ker.iter()) {
                for t in 0..n {
                    a[t] = (a[t] + ci * v[t]) % p;
                }
            }
            if propagate_ok(&s[0..13], &s[13..24], &a, r, aff, p) {
                found = true;
                break;
            }
        }
        if !found {
            return Ok(false);
        }
    }
    Ok(true)
}

// brute force over every coefficient vector mod m (small n only)
fn brute_within(k: &[u8; 24], m: u32, r: usize, aff: bool) -> u64 {
    if m == 10 && !digit_ok(k) {
        return 0;
    }
    let n = r + aff as usize;
    let tot = (m as u64).pow(n as u32);
    let mut c = 0;
    let s: Vec<u32> = k.iter().map(|&x| x as u32).collect();
    'o: for idx in 0..tot {
        let mut a = vec![0u32; n];
        let mut x = idx;
        for v in a.iter_mut() {
            *v = (x % m as u64) as u32;
            x /= m as u64;
        }
        let b = if aff { a[r] } else { 0 };
        for (lo, hi) in [(0usize, 13usize), (13, 24)] {
            for i in lo + r..hi {
                let mut v = b;
                for j in 1..=r {
                    v += a[j - 1] * s[i - j];
                }
                if v % m != s[i] {
                    continue 'o;
                }
            }
        }
        c += 1;
    }
    c
}
fn brute_single(k: &[u8; 24], m: u32, r: usize, aff: bool) -> bool {
    if m == 10 && !digit_ok(k) {
        return false;
    }
    let n = r + aff as usize;
    let tot = (m as u64).pow(n as u32);
    let s: Vec<u32> = k.iter().map(|&x| x as u32).collect();
    for idx in 0..tot {
        let mut a = vec![0u32; n];
        let mut x = idx;
        for v in a.iter_mut() {
            *v = (x % m as u64) as u32;
            x /= m as u64;
        }
        let b = if aff { a[r] } else { 0 };
        let mut ok = true;
        for i in r..13 {
            let mut v = b;
            for j in 1..=r {
                v += a[j - 1] * s[i - j];
            }
            if v % m != s[i] {
                ok = false;
                break;
            }
        }
        if ok && propagate_ok(&s[0..13], &s[13..24], &a, r, aff, m) {
            return true;
        }
    }
    false
}

struct Cell {
    m: u32,
    r: usize,
    aff: bool,
    single: bool,
}
fn cells() -> Vec<Cell> {
    let mut v = Vec::new();
    for single in [false, true] {
        for m in [26u32, 10] {
            for r in 1..=7 {
                for aff in [false, true] {
                    v.push(Cell { m, r, aff, single });
                }
            }
        }
    }
    v
}
fn cell_name(c: &Cell) -> String {
    format!(
        "{} m{} r{} {}",
        if c.single { "single" } else { "within" },
        c.m,
        c.r,
        if c.aff { "affine" } else { "linear" }
    )
}

const BUDGET: u64 = 62_748_517; // 13^7

// counts per cell for a given ciphertext; also returns fit lists and undecided counts
fn score(al: &[Alpha], tabs: &[Tab], ct: &[u8], want_list: bool) -> (Vec<(u64, u64)>, Vec<Vec<(usize, u64)>>, usize) {
    let pos = anchor_positions();
    let pt = anchor_plain();
    let cs = cells();
    let mut counts = vec![(0u64, 0u64); cs.len()];
    let mut lists = vec![Vec::new(); cs.len()];
    let mut maxdig = 0;
    for (ti, &t) in tabs.iter().enumerate() {
        let k = implied_keys(al, t, ct, &pos, &pt);
        maxdig = maxdig.max(k.iter().filter(|&&x| x <= 9).count());
        for (ci, c) in cs.iter().enumerate() {
            if c.single {
                match single_fit(&k, c.m, c.r, c.aff, BUDGET) {
                    Ok(true) => {
                        counts[ci].0 += 1;
                        if want_list {
                            lists[ci].push((ti, 0));
                        }
                    }
                    Ok(false) => {}
                    Err(()) => counts[ci].1 += 1,
                }
            } else if let Some(nsol) = within_fit(&k, c.m, c.r, c.aff) {
                counts[ci].0 += 1;
                if want_list {
                    lists[ci].push((ti, nsol));
                }
            }
        }
    }
    (counts, lists, maxdig)
}

fn tab_name(al: &[Alpha], t: Tab) -> String {
    format!("{} pt={} ct={}", SIGNS[t.s], al[t.p].name, al[t.c].name)
}

// planted key stream for cell
fn plant_keys(rng: &mut ChaCha8Rng, c: &Cell) -> (Vec<u8>, Vec<u32>) {
    let m = c.m;
    let n = c.r + c.aff as usize;
    let mut a: Vec<u32> = (0..n).map(|_| rng.random_range(0..m)).collect();
    if !c.aff {
        a.push(0);
    }
    let r = c.r;
    let b = a[r];
    let mut k = vec![0u32; 97];
    let rec = |k: &Vec<u32>, i: usize| -> u32 {
        let mut v = b;
        for j in 1..=r {
            v += a[j - 1] * k[i - j];
        }
        v % m
    };
    if c.single {
        for i in 0..97 {
            k[i] = if i < r { rng.random_range(0..m) } else { rec(&k, i) };
        }
    } else {
        for i in 0..97 {
            k[i] = if i < r || (34..63 + r).contains(&i) { rng.random_range(0..m) } else { rec(&k, i) };
        }
    }
    (k.iter().map(|&x| x as u8).collect(), a)
}

fn encrypt(al: &[Alpha], t: Tab, pt: &[u8], k: &[u8]) -> Vec<u8> {
    (0..97)
        .map(|i| al[t.c].order[encof(t.s, al[t.p].pos[pt[i] as usize], k[i]) as usize])
        .collect()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("k4");
    let al = alphabets();
    let tabs = tableaux(al.len());
    let ct: Vec<u8> = CT.bytes().map(|b| b - b'A').collect();
    assert_eq!(ct.len(), 97);
    let cs = cells();
    match mode {
        "k4" => {
            println!("alphabets {} tableaux {}", al.len(), tabs.len());
            let pos = anchor_positions();
            let pt = anchor_plain();
            for (j, &p) in pos.iter().enumerate() {
                assert!(p < 97);
                let _ = pt[j];
            }
            let (counts, lists, maxdig) = score(&al, &tabs, &ct, true);
            println!("maxdigits {}", maxdig);
            // list tableaux achieving max digits
            for (ti, &t) in tabs.iter().enumerate() {
                let k = implied_keys(&al, t, &ct, &pos, &pt);
                let d = k.iter().filter(|&&x| x <= 9).count();
                if d >= 17 {
                    println!("digits {} {} {}", d, ti, tab_name(&al, t));
                }
            }
            for (ci, c) in cs.iter().enumerate() {
                println!("CELL\t{}\t{}\tundecided={}", cell_name(c), counts[ci].0, counts[ci].1);
                for &(ti, ns) in &lists[ci] {
                    let t = tabs[ti];
                    let k = implied_keys(&al, t, &ct, &pos, &pt);
                    println!("  FIT\t{}\t{}\tnsol={}\tkeys={:?}", ti, tab_name(&al, t), ns, k);
                }
            }
        }
        "extend" => {
            // for within m26 r7 affine fits: enumerate all coefficient solutions mod 26 by brute force
            // over CRT of mod-2 and mod-13 solution sets, then extend and decrypt.
            let pos = anchor_positions();
            let pt = anchor_plain();
            let r = 7;
            for &t in &tabs {
                let k = implied_keys(&al, t, &ct, &pos, &pt);
                if within_fit(&k, 26, r, true).is_none() {
                    continue;
                }
                // solution sets per prime
                let mut sets: Vec<Vec<Vec<u32>>> = Vec::new();
                for p in [2u32, 13] {
                    let s: Vec<u32> = k.iter().map(|&x| x as u32 % p).collect();
                    let mut rows = Vec::new();
                    eqs(&s[0..13], r, true, &mut rows);
                    eqs(&s[13..24], r, true, &mut rows);
                    let (part, ker) = solve(&rows, 8, p).unwrap();
                    let d = ker.len() as u32;
                    let mut out = Vec::new();
                    for idx in 0..(p as u64).pow(d) {
                        let mut x = idx;
                        let mut a = part.clone();
                        for v in &ker {
                            let ci = (x % p as u64) as u32;
                            x /= p as u64;
                            for q in 0..8 {
                                a[q] = (a[q] + ci * v[q]) % p;
                            }
                        }
                        out.push(a);
                    }
                    sets.push(out);
                }
                for a2 in &sets[0] {
                    for a13 in &sets[1] {
                        let a: Vec<u32> = (0..8)
                            .map(|q| (0..26u32).find(|&x| x % 2 == a2[q] && x % 13 == a13[q]).unwrap())
                            .collect();
                        // verify directly mod 26
                        let s: Vec<u32> = k.iter().map(|&x| x as u32).collect();
                        let mut ok = true;
                        for (lo, hi) in [(0usize, 13usize), (13, 24)] {
                            for i in lo + r..hi {
                                let mut v = a[7];
                                for j in 1..=r {
                                    v += a[j - 1] * s[i - j];
                                }
                                if v % 26 != s[i] {
                                    ok = false;
                                }
                            }
                        }
                        assert!(ok);
                        // run2 forward 74..96
                        let mut kk = vec![None::<u32>; 97];
                        for j in 0..24 {
                            kk[pos[j]] = Some(s[j]);
                        }
                        for i in 74..97 {
                            let mut v = a[7];
                            for j in 1..=r {
                                v += a[j - 1] * kk[i - j].unwrap();
                            }
                            kk[i] = Some(v % 26);
                        }
                        // run1 backward if a7 unit mod 26
                        let a7 = a[6];
                        let unit = a7 % 2 == 1 && a7 % 13 != 0;
                        if unit {
                            let ia7 = (1..26u32).find(|&x| x * a7 % 26 == 1).unwrap();
                            for i in (0..21).rev() {
                                // k[i+7] = sum_{j=1..7} a_j k[i+7-j] + b  -> solve for k[i]
                                let mut v = kk[i + 7].unwrap() + 26 * 30 - a[7];
                                for j in 1..r {
                                    v += 26 * 30 - a[j - 1] * kk[i + 7 - j].unwrap();
                                }
                                kk[i] = Some(v % 26 * ia7 % 26);
                            }
                        }
                        // also run1 forward 34..62 (single-stream-style continuation, for reference)
                        let mut fw = kk.clone();
                        for i in 34..63 {
                            let mut v = a[7];
                            for j in 1..=r {
                                v += a[j - 1] * fw[i - j].unwrap();
                            }
                            fw[i] = Some(v % 26);
                        }
                        let dec = |ks: &Vec<Option<u32>>| -> String {
                            (0..97)
                                .map(|i| match ks[i] {
                                    Some(kv) => {
                                        let ci = al[t.c].pos[ct[i] as usize];
                                        (b'A' + al[t.p].order[decof(t.s, ci, kv as u8) as usize]) as char
                                    }
                                    None => '.',
                                })
                                .collect()
                        };
                        println!("{}\ta={:?}\ta7unit={}", tab_name(&al, t), a, unit);
                        println!("  within: {}", dec(&kk));
                        println!("  run1fw: {}", dec(&fw));
                    }
                }
            }
        }
        "null" => {
            let n: u64 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(200);
            let nth = 10;
            let seeds: Vec<u64> = (1..=n).collect();
            let chunks: Vec<Vec<u64>> = seeds.chunks(((n as usize) + nth - 1) / nth).map(|c| c.to_vec()).collect();
            let mut results: Vec<(u64, Vec<(u64, u64)>, usize)> = std::thread::scope(|sc| {
                let hs: Vec<_> = chunks
                    .iter()
                    .map(|ch| {
                        let al = &al;
                        let tabs = &tabs;
                        let ct = &ct;
                        sc.spawn(move || {
                            let mut out = Vec::new();
                            for &seed in ch {
                                let mut sh = ct.clone();
                                let mut rng = ChaCha8Rng::seed_from_u64(seed);
                                sh.shuffle(&mut rng);
                                let (c, _, md) = score(al, tabs, &sh, false);
                                out.push((seed, c, md));
                            }
                            out
                        })
                    })
                    .collect();
                hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
            });
            results.sort_by_key(|x| x.0);
            for (seed, c, md) in &results {
                let s: Vec<String> = c.iter().map(|(a, u)| if *u > 0 { format!("{}u{}", a, u) } else { a.to_string() }).collect();
                println!("SEED\t{}\t{}\t{}", seed, md, s.join(","));
            }
            println!("CELLS\t{}", cs.iter().map(cell_name).collect::<Vec<_>>().join(","));
        }
        "control" => {
            let trials: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(100);
            let mut rng = ChaCha8Rng::seed_from_u64(424242);
            let pos = anchor_positions();
            let pt = anchor_plain();
            for c in &cs {
                let mut acc = 0;
                let mut others = 0u64;
                let mut others_nontwin = 0u64;
                let mut undec = 0u64;
                for _ in 0..trials {
                    let ti = rng.random_range(0..tabs.len());
                    let t = tabs[ti];
                    let (k, _a) = plant_keys(&mut rng, c);
                    let mut ptxt: Vec<u8> = (0..97).map(|_| rng.random_range(0..26u8)).collect();
                    for (j, &p) in pos.iter().enumerate() {
                        ptxt[p] = pt[j];
                    }
                    let cip = encrypt(&al, t, &ptxt, &k);
                    // sanity: decryption round-trip
                    for i in 0..97 {
                        let d = al[t.p].order[decof(t.s, al[t.c].pos[cip[i] as usize], k[i]) as usize];
                        assert_eq!(d, ptxt[i]);
                    }
                    for (tj, &u) in tabs.iter().enumerate() {
                        let kk = implied_keys(&al, u, &cip, &pos, &pt);
                        let fit = if c.single {
                            match single_fit(&kk, c.m, c.r, c.aff, BUDGET) {
                                Ok(b) => b,
                                Err(()) => {
                                    undec += 1;
                                    false
                                }
                            }
                        } else {
                            within_fit(&kk, c.m, c.r, c.aff).is_some()
                        };
                        if tj == ti {
                            if fit {
                                acc += 1;
                            }
                        } else if fit {
                            others += 1;
                            let twin = u.p == t.p && u.c == t.c && ((u.s == 0 && t.s == 2) || (u.s == 2 && t.s == 0));
                            if !twin {
                                others_nontwin += 1;
                            }
                        }
                    }
                }
                println!(
                    "CONTROL\t{}\tplanted_accepted={}/{}\tother_accept_rate={:.3e}\tother_nontwin_rate={:.3e}\tundecided={}",
                    cell_name(c),
                    acc,
                    trials,
                    others as f64 / (trials as f64 * (tabs.len() - 1) as f64),
                    others_nontwin as f64 / (trials as f64 * (tabs.len() - 1) as f64),
                    undec
                );
            }
        }
        "brute" => {
            // brute force vs elimination on K4, shuffles 1..3, and planted texts
            let pos = anchor_positions();
            let pt = anchor_plain();
            let mut texts: Vec<(String, Vec<u8>)> = vec![("K4".into(), ct.clone())];
            for seed in 1..=3u64 {
                let mut sh = ct.clone();
                let mut rng = ChaCha8Rng::seed_from_u64(seed);
                sh.shuffle(&mut rng);
                texts.push((format!("shuffle{}", seed), sh));
            }
            let mut rng = ChaCha8Rng::seed_from_u64(99);
            let mut mism = 0;
            let mut comps = 0;
            let mut pos_fits = 0;
            for c in &cs {
                let n = c.r + c.aff as usize;
                let lim = if c.m == 26 { 3 } else { 4 };
                if n > lim {
                    continue;
                }
                let mut tx = texts.clone();
                for q in 0..2 {
                    let ti = rng.random_range(0..tabs.len());
                    let (k, _) = plant_keys(&mut rng, c);
                    let mut ptxt: Vec<u8> = (0..97).map(|_| rng.random_range(0..26u8)).collect();
                    for (j, &p) in pos.iter().enumerate() {
                        ptxt[p] = pt[j];
                    }
                    tx.push((format!("plant{}", q), encrypt(&al, tabs[ti], &ptxt, &k)));
                }
                for (name, text) in &tx {
                    let mut fe = 0;
                    let mut fb = 0;
                    for &u in &tabs {
                        let kk = implied_keys(&al, u, text, &pos, &pt);
                        let (e, b) = if c.single {
                            (single_fit(&kk, c.m, c.r, c.aff, BUDGET).unwrap(), brute_single(&kk, c.m, c.r, c.aff))
                        } else {
                            let e = within_fit(&kk, c.m, c.r, c.aff);
                            let b = brute_within(&kk, c.m, c.r, c.aff);
                            if let Some(ns) = e {
                                if ns != b {
                                    println!("  count mismatch {} {} {} vs {}", cell_name(c), name, ns, b);
                                    mism += 1;
                                }
                            }
                            (e.is_some(), b > 0)
                        };
                        comps += 1;
                        if e != b {
                            mism += 1;
                        }
                        if e {
                            fe += 1;
                        }
                        if b {
                            fb += 1;
                        }
                    }
                    pos_fits += fb;
                    println!("BRUTE\t{}\t{}\telim={}\tbrute={}", cell_name(c), name, fe, fb);
                }
            }
            println!("tableau-level comparisons {} mismatches {} brute positive fits {}", comps, mism, pos_fits);
        }
        _ => panic!("mode"),
    }
}
