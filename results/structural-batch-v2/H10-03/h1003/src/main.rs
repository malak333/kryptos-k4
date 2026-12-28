//! H10-03: periodic keys robust to an unknown phase shift of the BERLINCLOCK run.
//!
//! Model: positions 21..=33 use key column (i mod p); positions 63..=73 use key
//! column ((i + s) mod p), s in 0..p. The ciphertext letter is always read at the
//! true position i. Families: (a) 4,107 registered tableaux with a periodic key,
//! (b) general periodic substitution, (c) Quagmire I/II any alphabet,
//! (d) Quagmire III (each sign) and IV any alphabets.

mod solver;

use kryptos_k4::data::K4_CIPHERTEXT;
use kryptos_k4::eliminate::{
    AnchorLetter, QuagmireSide, Sign, anchor_letters, quagmire_any_alphabet_consistent,
    registered_alphabets,
};
use kryptos_k4::quagmire_search::{QuagmireKind, SearchResult, SearchSign, search_quagmire};
use rand::Rng;
use rand::seq::SliceRandom;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::SeedableRng;
use serde_json::{Value, json};
use solver::{Kind, SSign, Verdict};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

const RUN2_START: usize = 63;
const MAXP: usize = 26;

/// (true position, plain, cipher)
type Anc = (usize, u8, u8);

fn k4_ct() -> Vec<u8> {
    K4_CIPHERTEXT.bytes().map(|b| b - b'A').collect()
}

fn anchors_with_ct(ct: &[u8]) -> Vec<Anc> {
    anchor_letters().iter().map(|a| (a.position, a.plain, ct[a.position])).collect()
}

fn colpos(pos: usize, s: usize) -> usize {
    if pos >= RUN2_START { pos + s } else { pos }
}

/// Anchors with the column position used for key-column assignment.
fn shifted(anc: &[Anc], s: usize) -> Vec<(usize, u8, u8)> {
    anc.iter().map(|&(pos, p, c)| (colpos(pos, s), p, c)).collect()
}

fn as_repo(sh: &[(usize, u8, u8)]) -> Vec<AnchorLetter> {
    sh.iter().map(|&(position, plain, cipher)| AnchorLetter { position, plain, cipher }).collect()
}

fn cells() -> Vec<(usize, usize)> {
    let mut v = Vec::new();
    for p in 1..=MAXP {
        for s in 0..p {
            v.push((p, s));
        }
    }
    v
}

fn par_map<T: Sync, R: Send>(items: &[T], threads: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= items.len() {
                    break;
                }
                let r = f(&items[i]);
                out.lock().unwrap()[i] = Some(r);
            });
        }
    });
    out.into_inner().unwrap().into_iter().map(|x| x.unwrap()).collect()
}

// ---------------------------------------------------------------- family (a)

struct Tab {
    a: [u8; 26], // position of letter in plain alphabet
    b: [u8; 26], // position of letter in cipher alphabet
    binv: [u8; 26],
    sign: Sign,
    label: String,
}

fn positions(order: &[u8]) -> [u8; 26] {
    let mut pos = [0u8; 26];
    for (i, &l) in order.iter().enumerate() {
        pos[l as usize] = i as u8;
    }
    pos
}

fn tableaux() -> Vec<Tab> {
    let alphs = registered_alphabets();
    assert_eq!(alphs.len(), 37, "registered alphabets");
    let mut v = Vec::new();
    for pa in &alphs {
        for ca in &alphs {
            for sign in Sign::ALL {
                let po: Vec<u8> = pa.symbols().bytes().map(|b| b - b'A').collect();
                let co: Vec<u8> = ca.symbols().bytes().map(|b| b - b'A').collect();
                let mut binv = [0u8; 26];
                binv.copy_from_slice(&co);
                v.push(Tab {
                    a: positions(&po),
                    b: positions(&co),
                    binv,
                    sign,
                    label: format!("{:?} pt={} ct={}", sign, pa.label, ca.label),
                });
            }
        }
    }
    assert_eq!(v.len(), 4107);
    v
}

/// Does the tableau with a periodic key fit at (p, s)?
fn tab_fits(t: &Tab, sh: &[(usize, u8, u8)], p: usize) -> bool {
    let mut key = [u8::MAX; MAXP];
    for &(cp, pl, ci) in sh {
        let k = t.sign.key(t.a[pl as usize], t.b[ci as usize]);
        let col = cp % p;
        if key[col] == u8::MAX {
            key[col] = k;
        } else if key[col] != k {
            return false;
        }
    }
    true
}

fn checks_at(sh: &[(usize, u8, u8)], p: usize) -> usize {
    let mut seen = [false; MAXP];
    let mut distinct = 0;
    for &(cp, _, _) in sh {
        if !seen[cp % p] {
            seen[cp % p] = true;
            distinct += 1;
        }
    }
    sh.len() - distinct
}

/// Count of tableaux fitting at every (p, s), in `cells()` order.
fn family_a_counts(tabs: &[Tab], anc: &[Anc]) -> Vec<usize> {
    cells()
        .iter()
        .map(|&(p, s)| {
            let sh = shifted(anc, s);
            tabs.iter().filter(|t| tab_fits(t, &sh, p)).count()
        })
        .collect()
}

// ---------------------------------------------------------------- family (b)

fn general_fits(sh: &[(usize, u8, u8)], p: usize) -> bool {
    let mut fwd = vec![[u8::MAX; 26]; p];
    let mut bwd = vec![[u8::MAX; 26]; p];
    for &(cp, pl, ci) in sh {
        let col = cp % p;
        let f = &mut fwd[col][pl as usize];
        if *f == u8::MAX {
            *f = ci;
        } else if *f != ci {
            return false;
        }
        let b = &mut bwd[col][ci as usize];
        if *b == u8::MAX {
            *b = pl;
        } else if *b != pl {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------- families (c), (d)

#[derive(Clone, Copy)]
struct QCell {
    name: &'static str,
    kind: QuagmireKind,
    sign: SearchSign,
    mkind: Kind,
    msign: SSign,
}

fn qcells() -> Vec<QCell> {
    let mut v = Vec::new();
    for (name, kind, mkind) in [
        ("quagmire-i", QuagmireKind::I, Kind::I),
        ("quagmire-ii", QuagmireKind::II, Kind::II),
        ("quagmire-iii", QuagmireKind::III, Kind::III),
        ("quagmire-iv", QuagmireKind::IV, Kind::IV),
    ] {
        for (sign, msign) in [
            (SearchSign::VigenereOrVariant, SSign::Vig),
            (SearchSign::Beaufort, SSign::Beau),
        ] {
            v.push(QCell { name, kind, sign, mkind, msign });
        }
    }
    v
}

fn sign_name(s: SearchSign) -> &'static str {
    match s {
        SearchSign::VigenereOrVariant => "vigenere-or-variant",
        SearchSign::Beaufort => "beaufort",
    }
}

fn res_name(r: SearchResult) -> &'static str {
    match r {
        SearchResult::Possible => "solvable",
        SearchResult::Impossible => "impossible",
        SearchResult::Undecided => "undecided",
    }
}

fn ver_name(r: Verdict) -> &'static str {
    match r {
        Verdict::Solvable => "solvable",
        Verdict::Impossible => "impossible",
        Verdict::Undecided => "undecided",
    }
}

/// Rebuild full alphabets and keys from the independent solver's solution and
/// re-encrypt every anchor under the shifted column assignment.
fn reencrypt_check(
    sol: &[u32],
    sh: &[(usize, u8, u8)],
    p: usize,
    kind: Kind,
    sign: SSign,
) -> (bool, String, String, Vec<i32>) {
    let val = |d: u32| -> Option<u8> { if d.count_ones() == 1 { Some(d.trailing_zeros() as u8) } else { None } };
    let fill = |side: usize| -> [u8; 26] {
        // side 0 = plain vars 0..26, side 1 = cipher vars 26..52
        let mut pos = [u8::MAX; 26];
        let mut taken = [false; 26];
        for l in 0..26 {
            let v = if kind == Kind::III { l } else { 26 * side + l };
            let d = sol[v];
            // A variable left with a full or partial domain is unconstrained.
            if let Some(x) = val(d) {
                if !taken[x as usize] && d != solver::FULL {
                    pos[l] = x;
                    taken[x as usize] = true;
                }
            }
        }
        let mut free = (0..26u8).filter(|x| !taken[*x as usize]);
        for l in 0..26 {
            if pos[l] == u8::MAX {
                pos[l] = free.next().unwrap();
            }
        }
        pos
    };
    let ppos = match kind {
        Kind::II => positions(&(0..26).collect::<Vec<u8>>()),
        _ => fill(0),
    };
    let cpos = match kind {
        Kind::I => positions(&(0..26).collect::<Vec<u8>>()),
        Kind::III => ppos,
        _ => fill(1),
    };
    // keys per column from the anchors (first anchor in each column)
    let mut key = vec![-1i32; p];
    for &(cp, pl, ci) in sh {
        let col = cp % p;
        if key[col] < 0 {
            let (a, b) = (ppos[pl as usize] as i32, cpos[ci as usize] as i32);
            key[col] = match sign {
                SSign::Vig => (b - a).rem_euclid(26),
                SSign::Beau => (b + a).rem_euclid(26),
            };
        }
    }
    let mut cinv = [0u8; 26];
    for l in 0..26 {
        cinv[cpos[l] as usize] = l as u8;
    }
    let ok = sh.iter().all(|&(cp, pl, ci)| {
        let k = key[cp % p];
        let a = ppos[pl as usize] as i32;
        let idx = match sign {
            SSign::Vig => (a + k).rem_euclid(26),
            SSign::Beau => (k - a).rem_euclid(26),
        };
        cinv[idx as usize] == ci
    });
    // injectivity
    let inj = |pos: &[u8; 26]| {
        let mut s = [false; 26];
        pos.iter().all(|&x| !std::mem::replace(&mut s[x as usize], true))
    };
    let order = |pos: &[u8; 26]| -> String {
        let mut o = [b'?'; 26];
        for l in 0..26 {
            o[pos[l] as usize] = b'A' + l as u8;
        }
        String::from_utf8(o.to_vec()).unwrap()
    };
    (ok && inj(&ppos) && inj(&cpos), order(&ppos), order(&cpos), key)
}

// ---------------------------------------------------------------- modes

/// Exact jobs, one JSON line per (solver, kind, sign, period, shift), printed
/// as soon as each finishes. Filters: env SOLVERS (repo,indep), KINDS
/// (comma list of names like quagmire-iii/beaufort), SHIFT0 (only shift 0),
/// PMIN/PMAX.
fn exact_jobs(threads: usize, budget: u64) {
    let anc = anchors_with_ct(&k4_ct());
    let solvers: Vec<String> = std::env::var("SOLVERS").unwrap_or("repo,indep".into()).split(',').map(String::from).collect();
    let kinds: Option<Vec<String>> = std::env::var("KINDS").ok().map(|k| k.split(',').map(String::from).collect());
    let shift0 = std::env::var("SHIFT0").is_ok();
    let pmin: usize = std::env::var("PMIN").ok().and_then(|x| x.parse().ok()).unwrap_or(1);
    let pmax: usize = std::env::var("PMAX").ok().and_then(|x| x.parse().ok()).unwrap_or(MAXP);
    // CELLS="p:s,p:s,..." restricts to those cells.
    let only_cells: Option<Vec<(usize, usize)>> = std::env::var("CELLS").ok().map(|c| {
        c.split(',').filter(|x| !x.is_empty()).map(|x| {
            let (a, b) = x.split_once(':').unwrap();
            (a.parse().unwrap(), b.parse().unwrap())
        }).collect()
    });
    let mut jobs: Vec<(String, QCell, usize, usize)> = Vec::new();
    for q in qcells() {
        let tag = format!("{}/{}", q.name, sign_name(q.sign));
        if let Some(k) = &kinds { if !k.contains(&tag) { continue; } }
        for &(p, s) in &cells() {
            if p < pmin || p > pmax || (shift0 && s != 0) { continue; }
            if let Some(only) = &only_cells { if !only.contains(&(p, s)) { continue; } }
            for sv in &solvers { jobs.push((sv.clone(), q, p, s)); }
        }
    }
    let lock = Mutex::new(());
    par_map(&jobs, threads, |(sv, q, p, s)| {
        let (p, s) = (*p, *s);
        let sh = shifted(&anc, s);
        let t0 = Instant::now();
        let line = if sv == "repo" {
            let (r, n) = search_quagmire(&as_repo(&sh), q.kind, q.sign, p, budget);
            json!({"solver": "repo", "kind": q.name, "sign": sign_name(q.sign), "period": p, "shift": s,
                   "result": res_name(r), "nodes": n, "secs": t0.elapsed().as_secs_f64()})
        } else {
            let mut m = solver::build(&sh, p, q.mkind, q.msign, budget);
            let v = m.solve();
            let mut wit = Value::Null;
            if let Some(d) = &m.solution {
                let (ok, pa, ca, key) = reencrypt_check(d, &sh, p, q.mkind, q.msign);
                assert!(ok, "independent solution failed re-encryption {} {:?} p={p} s={s}", q.name, q.msign);
                wit = json!({"reencrypts_24_of_24": ok, "plain_alphabet": pa, "cipher_alphabet": ca, "keys": key});
            }
            json!({"solver": "indep", "kind": q.name, "sign": sign_name(q.sign), "period": p, "shift": s,
                   "result": ver_name(v), "nodes": m.nodes, "secs": t0.elapsed().as_secs_f64(), "witness": wit})
        };
        let _g = lock.lock().unwrap();
        println!("{}", line);
        use std::io::Write;
        std::io::stdout().flush().unwrap();
    });
}

fn score_k4(tabs: &[Tab]) -> Value {
    let anc = anchors_with_ct(&k4_ct());
    let cl = cells();
    // (a)
    let counts = family_a_counts(tabs, &anc);
    let mut fam_a = Vec::new();
    for (i, &(p, s)) in cl.iter().enumerate() {
        let sh = shifted(&anc, s);
        let fitting: Vec<String> = if counts[i] <= 40 {
            tabs.iter().filter(|t| tab_fits(t, &sh, p)).map(|t| t.label.clone()).collect()
        } else {
            vec![]
        };
        let checks = checks_at(&sh, p);
        fam_a.push(json!({"period": p, "shift": s, "fitting": counts[i], "checks": checks,
            "expected_independent": 4107.0 * 26f64.powi(-(checks as i32)), "labels": fitting}));
    }
    // Standard/Kryptos tableaux only (F15 line: Vigenere/Beaufort/variant, std or Kryptos alphabet, same alphabet both sides).
    let stdk: Vec<&Tab> = tabs
        .iter()
        .filter(|t| t.label.ends_with("pt=standard ct=standard") || t.label.ends_with("pt=kryptos ct=kryptos"))
        .collect();
    assert_eq!(stdk.len(), 6);
    let mut stdk_rows = Vec::new();
    for &(p, s) in &cl {
        let sh = shifted(&anc, s);
        let f: Vec<String> = stdk.iter().filter(|t| tab_fits(t, &sh, p)).map(|t| t.label.clone()).collect();
        if !f.is_empty() {
            stdk_rows.push(json!({"period": p, "shift": s, "fitting": f}));
        }
    }
    // (b)
    let fam_b: Vec<Value> = cl
        .iter()
        .map(|&(p, s)| json!({"period": p, "shift": s, "solvable": general_fits(&shifted(&anc, s), p)}))
        .collect();
    // (c) union-find (repo, necessary)
    let mut uf = Vec::new();
    for &(p, s) in &cl {
        let sh = shifted(&anc, s);
        uf.push(json!({"period": p, "shift": s,
            "quagmire-i": quagmire_any_alphabet_consistent(&sh, p, QuagmireSide::Plain),
            "quagmire-ii": quagmire_any_alphabet_consistent(&sh, p, QuagmireSide::Cipher)}));
    }
    json!({"family_a": fam_a, "family_a_standard_kryptos_fits": stdk_rows, "family_b": fam_b,
           "family_c_union_find": uf})
}

fn shuffle(seed: u64) -> Vec<u8> {
    let mut ct = k4_ct();
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    ct.shuffle(&mut rng);
    ct
}

/// Null for (a), (b), (c union-find + exact I/II with the repo search).
fn null_cheap(threads: usize, budget: u64, tabs: &[Tab], seeds: &[u64]) -> Value {
    let cl = cells();
    let rows = par_map(seeds, threads, |&seed| {
        let ct = shuffle(seed);
        let anc = anchors_with_ct(&ct);
        let a = family_a_counts(tabs, &anc);
        let mut b = Vec::new();
        let mut uf1 = Vec::new();
        let mut uf2 = Vec::new();
        let mut ex1 = Vec::new();
        let mut ex2 = Vec::new();
        for &(p, s) in &cl {
            let sh = shifted(&anc, s);
            b.push(general_fits(&sh, p));
            let u1 = quagmire_any_alphabet_consistent(&sh, p, QuagmireSide::Plain);
            let u2 = quagmire_any_alphabet_consistent(&sh, p, QuagmireSide::Cipher);
            uf1.push(u1);
            uf2.push(u2);
            let rep = as_repo(&sh);
            let e1 = if u1 { res_name(search_quagmire(&rep, QuagmireKind::I, SearchSign::VigenereOrVariant, p, budget).0) } else { "impossible" };
            let e2 = if u2 { res_name(search_quagmire(&rep, QuagmireKind::II, SearchSign::VigenereOrVariant, p, budget).0) } else { "impossible" };
            ex1.push(e1);
            ex2.push(e2);
        }
        json!({"seed": seed, "a": a, "b": b, "uf_i": uf1, "uf_ii": uf2, "exact_i": ex1, "exact_ii": ex2})
    });
    json!({"cells": cl, "rows": rows})
}

/// Null for (d) with the repo search at a reduced budget.
fn null_d(threads: usize, budget: u64, seeds: &[u64]) -> Value {
    // CELLS="p:s,..." restricts to class representatives.
    let cl: Vec<(usize, usize)> = match std::env::var("CELLS") {
        Ok(c) => c.split(',').filter(|x| !x.is_empty()).map(|x| {
            let (a, b) = x.split_once(':').unwrap();
            (a.parse().unwrap(), b.parse().unwrap())
        }).collect(),
        Err(_) => cells(),
    };
    let qs: Vec<QCell> = qcells()
        .into_iter()
        .filter(|q| q.kind == QuagmireKind::III || (q.kind == QuagmireKind::IV && q.sign == SearchSign::VigenereOrVariant))
        .collect();
    let jobs: Vec<(u64, usize)> = seeds.iter().flat_map(|&s| (0..qs.len()).map(move |q| (s, q))).collect();
    let rows = par_map(&jobs, threads, |&(seed, qi)| {
        let q = qs[qi];
        let ct = shuffle(seed);
        let anc = anchors_with_ct(&ct);
        let mut res = Vec::new();
        let mut nodes = 0u64;
        for &(p, s) in &cl {
            let sh = shifted(&anc, s);
            let (r, n) = search_quagmire(&as_repo(&sh), q.kind, q.sign, p, budget);
            nodes += n;
            res.push(res_name(r));
        }
        json!({"seed": seed, "kind": q.name, "sign": sign_name(q.sign), "results": res, "nodes": nodes})
    });
    json!({"cells": cl, "budget": budget, "rows": rows})
}

// ---------------------------------------------------------------- planted control

fn rand_perm(rng: &mut ChaCha8Rng) -> Vec<u8> {
    let mut v: Vec<u8> = (0..26).collect();
    v.shuffle(rng);
    v
}

/// Synthetic 97-letter encryption: random plaintext, key column of position i
/// is (i + s*[i >= cut]) mod p. Returns anchors (true pos, plain, cipher).
fn planted_encrypt(
    rng: &mut ChaCha8Rng,
    p: usize,
    s: usize,
    cut: usize,
    enc: &dyn Fn(usize, u8) -> u8,
) -> (Vec<u8>, Vec<u8>, Vec<Anc>) {
    let pt: Vec<u8> = (0..97).map(|_| rng.random_range(0..26u8)).collect();
    let ct: Vec<u8> = (0..97)
        .map(|i| {
            let col = (i + if i >= cut { s } else { 0 }) % p;
            enc(col, pt[i])
        })
        .collect();
    let anc = anchor_letters().iter().map(|a| (a.position, pt[a.position], ct[a.position])).collect();
    (pt, ct, anc)
}

fn control(threads: usize, budget: u64, tabs: &[Tab], trials: usize) -> Value {
    let mut out = serde_json::Map::new();
    // (a) and (b): cheap, many trials.
    {
        let mut rng = ChaCha8Rng::seed_from_u64(1003);
        let (mut acc, mut wrong_tab_rej, mut wrong_tab_tot, mut wrong_shift_rej, mut wrong_shift_tot) = (0, 0, 0, 0, 0);
        let (mut b_acc, mut b_ws_rej, mut b_ws_tot) = (0, 0, 0);
        let mut small_p = (0usize, 0usize); // wrong-shift rejections at p <= 12
        for _ in 0..trials {
            let p = rng.random_range(1..=MAXP);
            let s = rng.random_range(0..p);
            let cut = rng.random_range(34..=63);
            let ti = rng.random_range(0..tabs.len());
            let t = &tabs[ti];
            let key: Vec<u8> = (0..p).map(|_| rng.random_range(0..26u8)).collect();
            let enc = |col: usize, pl: u8| -> u8 {
                let a = t.a[pl as usize] as i32;
                let k = key[col] as i32;
                let idx = match t.sign {
                    Sign::Vigenere => a + k,
                    Sign::Beaufort => k - a,
                    Sign::VariantBeaufort => a - k,
                }
                .rem_euclid(26);
                t.binv[idx as usize]
            };
            let (_, _, anc) = planted_encrypt(&mut rng, p, s, cut, &enc);
            let sh = shifted(&anc, s);
            if tab_fits(t, &sh, p) {
                acc += 1;
            }
            for _ in 0..20 {
                let oj = rng.random_range(0..tabs.len());
                if oj / 3 == ti / 3 {
                    continue; // same alphabet pair: other signs can be equivalent
                }
                wrong_tab_tot += 1;
                if !tab_fits(&tabs[oj], &sh, p) {
                    wrong_tab_rej += 1;
                }
            }
            for s2 in 0..p {
                if s2 != s {
                    wrong_shift_tot += 1;
                    let r = !tab_fits(t, &shifted(&anc, s2), p);
                    if r {
                        wrong_shift_rej += 1;
                    }
                    if p <= 12 {
                        small_p.1 += 1;
                        if r {
                            small_p.0 += 1;
                        }
                    }
                }
            }
            // (b) general: random permutation per column
            let perms: Vec<Vec<u8>> = (0..p).map(|_| rand_perm(&mut rng)).collect();
            let encb = |col: usize, pl: u8| perms[col][pl as usize];
            let (_, _, ancb) = planted_encrypt(&mut rng, p, s, cut, &encb);
            if general_fits(&shifted(&ancb, s), p) {
                b_acc += 1;
            }
            for s2 in 0..p {
                if s2 != s {
                    b_ws_tot += 1;
                    if !general_fits(&shifted(&ancb, s2), p) {
                        b_ws_rej += 1;
                    }
                }
            }
        }
        out.insert("family_a".into(), json!({"trials": trials, "true_config_accepted": acc,
            "random_other_tableau_rejected": wrong_tab_rej, "random_other_tableau_total": wrong_tab_tot,
            "wrong_shift_rejected": wrong_shift_rej, "wrong_shift_total": wrong_shift_tot,
            "wrong_shift_rejected_p_le_12": small_p.0, "wrong_shift_total_p_le_12": small_p.1}));
        out.insert("family_b".into(), json!({"trials": trials, "true_config_accepted": b_acc,
            "wrong_shift_rejected": b_ws_rej, "wrong_shift_total": b_ws_tot}));
    }
    // (c), (d): every Quagmire kind and sign; both solvers; random alphabets.
    let qs = qcells();
    let jobs: Vec<(usize, usize)> = (0..qs.len()).flat_map(|q| (0..trials.min(60)).map(move |t| (q, t))).collect();
    let rows = par_map(&jobs, threads, |&(qi, trial)| {
        let q = qs[qi];
        let mut rng = ChaCha8Rng::seed_from_u64(10_000 + 1000 * qi as u64 + trial as u64);
        let p = rng.random_range(1..=MAXP);
        let s = rng.random_range(0..p);
        let cut = rng.random_range(34..=63);
        let id: Vec<u8> = (0..26).collect();
        let po = if q.kind == QuagmireKind::II { id.clone() } else { rand_perm(&mut rng) };
        let co = match q.kind {
            QuagmireKind::I => id.clone(),
            QuagmireKind::III => po.clone(),
            _ => rand_perm(&mut rng),
        };
        let ppos = positions(&po);
        let key: Vec<u8> = (0..p).map(|_| rng.random_range(0..26u8)).collect();
        let enc = |col: usize, pl: u8| -> u8 {
            let a = ppos[pl as usize] as i32;
            let k = key[col] as i32;
            let idx = match q.sign {
                SearchSign::VigenereOrVariant => a + k,
                SearchSign::Beaufort => k - a,
            }
            .rem_euclid(26);
            co[idx as usize]
        };
        let (_, _, anc) = planted_encrypt(&mut rng, p, s, cut, &enc);
        let sh = shifted(&anc, s);
        let (r, _) = search_quagmire(&as_repo(&sh), q.kind, q.sign, p, budget);
        let mut m = solver::build(&sh, p, q.mkind, q.msign, budget);
        let v = m.solve();
        // wrong shifts and a uniformly random ciphertext at the true (p, s)
        let mut wrong = Vec::new();
        for s2 in 0..p {
            if s2 != s {
                let sh2 = shifted(&anc, s2);
                let (r2, _) = search_quagmire(&as_repo(&sh2), q.kind, q.sign, p, budget / 10);
                let mut m2 = solver::build(&sh2, p, q.mkind, q.msign, budget / 10);
                wrong.push((res_name(r2), ver_name(m2.solve())));
            }
        }
        let rct: Vec<u8> = (0..97).map(|_| rng.random_range(0..26u8)).collect();
        let ranc: Vec<Anc> = anc.iter().map(|&(pos, pl, _)| (pos, pl, rct[pos])).collect();
        let rsh = shifted(&ranc, s);
        let (rr, _) = search_quagmire(&as_repo(&rsh), q.kind, q.sign, p, budget / 10);
        let mut rm = solver::build(&rsh, p, q.mkind, q.msign, budget / 10);
        let rv = rm.solve();
        json!({"kind": q.name, "sign": sign_name(q.sign), "period": p, "shift": s, "cut": cut,
               "repo": res_name(r), "independent": ver_name(v),
               "wrong_shift": wrong, "random_ct_repo": res_name(rr), "random_ct_independent": ver_name(rv)})
    });
    out.insert("families_c_d".into(), json!(rows));
    Value::Object(out)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("help");
    let threads: usize = std::env::var("THREADS").ok().and_then(|x| x.parse().ok()).unwrap_or(6);
    let budget: u64 = std::env::var("BUDGET").ok().and_then(|x| x.parse().ok()).unwrap_or(2_000_000_000);
    let t0 = Instant::now();
    let tabs = tableaux();
    let v = match mode {
        "exact" => {
            exact_jobs(threads, budget);
            return;
        }
        "score" => score_k4(&tabs),
        "control" => {
            let trials: usize = args.get(2).and_then(|x| x.parse().ok()).unwrap_or(2000);
            control(threads, budget, &tabs, trials)
        }
        "null-cheap" => {
            let lo: u64 = args.get(2).and_then(|x| x.parse().ok()).unwrap_or(1);
            let hi: u64 = args.get(3).and_then(|x| x.parse().ok()).unwrap_or(200);
            null_cheap(threads, budget, &tabs, &(lo..=hi).collect::<Vec<_>>())
        }
        "null-d" => {
            let lo: u64 = args.get(2).and_then(|x| x.parse().ok()).unwrap_or(1);
            let hi: u64 = args.get(3).and_then(|x| x.parse().ok()).unwrap_or(200);
            null_d(threads, budget, &(lo..=hi).collect::<Vec<_>>())
        }
        _ => {
            eprintln!("usage: h1003 exact|score|control [trials]|null-cheap [lo hi]|null-d [lo hi]  (env THREADS, BUDGET)");
            std::process::exit(2);
        }
    };
    eprintln!("{mode} done in {:.1}s (threads={threads}, budget={budget})", t0.elapsed().as_secs_f64());
    println!("{}", serde_json::to_string(&v).unwrap());
}
