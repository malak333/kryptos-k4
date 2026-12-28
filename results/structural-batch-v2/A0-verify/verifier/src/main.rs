// Independent A0 verifier. Written from the preregistration text only; it does not
// import the repo crate or the analyst's code.
//
// Conventions (prereg): letters A=0..Z=25, positions zero-based, column = pos mod period.
//   Vigenere      c = p + k
//   Beaufort      c = k - p
//   variant Beau  c = p - k        (mod 26, on alphabet indices)
// Quagmire I  : S(c) = P(p) (+) k     P free, ciphertext standard
// Quagmire II : C(c) = S(p) (+) k     C free, plaintext standard
// Quagmire III: M(c) = M(p) (+) k     one free alphabet M on both sides
// General periodic substitution: any bijection per column.

use std::env;
use std::time::Instant;

const CT: &str = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
const RUNS: [(usize, &str); 2] = [(21, "EASTNORTHEAST"), (63, "BERLINCLOCK")];

fn md(x: i32) -> i32 {
    ((x % 26) + 26) % 26
}

// ---------------- RNG (splitmix64) ----------------
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn perm26(&mut self) -> [i32; 26] {
        let mut a: [i32; 26] = core::array::from_fn(|i| i as i32);
        for i in (1..26).rev() {
            let j = self.below(i + 1);
            a.swap(i, j);
        }
        a
    }
    fn shuffle(&mut self, v: &mut [u8]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}

fn letters(s: &str) -> Vec<u8> {
    s.bytes().map(|b| b - b'A').collect()
}

/// (pos, plain, cipher) for the 24 anchors read from ciphertext `ct`.
fn anchors(ct: &[u8]) -> Vec<(usize, i32, i32)> {
    let mut v = Vec::new();
    for (start, w) in RUNS {
        for (j, b) in w.bytes().enumerate() {
            let pos = start + j;
            v.push((pos, (b - b'A') as i32, ct[pos] as i32));
        }
    }
    v
}

// ---------------- general periodic substitution ----------------
fn gps_fits(anc: &[(usize, i32, i32)], p: usize) -> bool {
    for i in 0..anc.len() {
        for j in (i + 1)..anc.len() {
            let (a, b) = (anc[i], anc[j]);
            if a.0 % p == b.0 % p && ((a.1 == b.1) != (a.2 == b.2)) {
                return false;
            }
        }
    }
    true
}

fn gps_testable(anc: &[(usize, i32, i32)], p: usize) -> bool {
    for i in 0..anc.len() {
        for j in (i + 1)..anc.len() {
            if anc[i].0 % p == anc[j].0 % p {
                return true;
            }
        }
    }
    false
}

// ---------------- Quagmire families ----------------
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fam {
    Q1,
    Q2,
    Q3,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sign {
    Vig,
    Beau,
    Var,
}
fn comb(x: i32, k: i32, s: Sign) -> i32 {
    match s {
        Sign::Vig => md(x + k),
        Sign::Beau => md(k - x),
        Sign::Var => md(x - k),
    }
}

#[derive(Clone, Debug)]
struct Expr {
    terms: Vec<(i32, usize)>,
    c: i32,
}

/// Key expression k = sum coef*var + c for one anchor. Vars 0..25 = P/M letters,
/// 26..51 = C letters.
fn key_expr(f: Fam, s: Sign, p: i32, c: i32) -> Expr {
    let p_ = p as usize;
    let c_ = c as usize;
    let mut terms: Vec<(i32, usize)>;
    let k;
    match (f, s) {
        // S(c) = P(p) + k  => k = S(c) - P(p)
        (Fam::Q1, Sign::Vig) => { terms = vec![(-1, p_)]; k = c; }
        // S(c) = k - P(p)  => k = S(c) + P(p)
        (Fam::Q1, Sign::Beau) => { terms = vec![(1, p_)]; k = c; }
        // S(c) = P(p) - k  => k = P(p) - S(c)
        (Fam::Q1, Sign::Var) => { terms = vec![(1, p_)]; k = -c; }
        // C(c) = S(p) + k  => k = C(c) - S(p)
        (Fam::Q2, Sign::Vig) => { terms = vec![(1, 26 + c_)]; k = -p; }
        (Fam::Q2, Sign::Beau) => { terms = vec![(1, 26 + c_)]; k = p; }
        (Fam::Q2, Sign::Var) => { terms = vec![(-1, 26 + c_)]; k = p; }
        (Fam::Q3, Sign::Vig) => { terms = vec![(1, c_), (-1, p_)]; k = 0; }
        (Fam::Q3, Sign::Beau) => { terms = vec![(1, c_), (1, p_)]; k = 0; }
        (Fam::Q3, Sign::Var) => { terms = vec![(1, p_), (-1, c_)]; k = 0; }
    }
    // merge equal vars
    terms.sort_by_key(|t| t.1);
    let mut merged: Vec<(i32, usize)> = Vec::new();
    for (co, v) in terms {
        if let Some(last) = merged.last_mut() {
            if last.1 == v {
                last.0 += co;
                continue;
            }
        }
        merged.push((co, v));
    }
    merged.retain(|t| md(t.0) != 0);
    Expr { terms: merged, c: md(k) }
}

fn inv26(a: i32) -> Option<i32> {
    let a = md(a);
    (1..26).find(|&x| md(a * x) == 1)
}

struct Problem {
    cols: Vec<Vec<Expr>>, // only columns with >= 2 anchors
    order: Vec<usize>,    // branching order candidates (static degree)
}

#[derive(Clone)]
struct State {
    val: [i8; 52],
    used: [[bool; 26]; 2],
}

fn eval(e: &Expr, st: &State) -> Option<i32> {
    let mut s = e.c;
    for &(co, v) in &e.terms {
        let x = st.val[v];
        if x < 0 {
            return None;
        }
        s += co * x as i32;
    }
    Some(md(s))
}

fn assign(st: &mut State, v: usize, x: i32) -> bool {
    let g = v / 26;
    if st.val[v] >= 0 {
        return st.val[v] as i32 == x;
    }
    if st.used[g][x as usize] {
        return false;
    }
    st.val[v] = x as i8;
    st.used[g][x as usize] = true;
    true
}

fn propagate(pr: &Problem, st: &mut State) -> bool {
    loop {
        let mut changed = false;
        for col in &pr.cols {
            let mut k: Option<i32> = None;
            for e in col {
                if let Some(v) = eval(e, st) {
                    match k {
                        None => k = Some(v),
                        Some(k0) if k0 != v => return false,
                        _ => {}
                    }
                }
            }
            if let Some(k) = k {
                for e in col {
                    let mut unk: Option<(i32, usize)> = None;
                    let mut n_unk = 0;
                    let mut rest = e.c;
                    for &(co, v) in &e.terms {
                        if st.val[v] < 0 {
                            n_unk += 1;
                            unk = Some((co, v));
                        } else {
                            rest += co * st.val[v] as i32;
                        }
                    }
                    if n_unk == 1 {
                        let (co, v) = unk.unwrap();
                        if let Some(ic) = inv26(co) {
                            let x = md(ic * (k - rest));
                            if !assign(st, v, x) {
                                return false;
                            }
                            changed = true;
                        }
                    } else if n_unk == 0 && md(rest) != k {
                        return false;
                    }
                }
            }
        }
        if !changed {
            return true;
        }
    }
}

enum Outcome {
    Impossible,
    Solvable(State),
    Undecided,
}

fn dfs(pr: &Problem, st: State, nodes: &mut u64, budget: u64) -> Outcome {
    *nodes += 1;
    if *nodes > budget {
        return Outcome::Undecided;
    }
    let mut st = st;
    if !propagate(pr, &mut st) {
        return Outcome::Impossible;
    }
    let var = pr.order.iter().copied().find(|&v| st.val[v] < 0);
    let var = match var {
        None => return Outcome::Solvable(st),
        Some(v) => v,
    };
    let g = var / 26;
    let group_empty = !st.used[g].iter().any(|&u| u);
    let mut undecided = false;
    for x in 0..26 {
        if group_empty && x != 0 {
            break; // translation symmetry of the free alphabet
        }
        if st.used[g][x] {
            continue;
        }
        let mut s2 = st.clone();
        assign(&mut s2, var, x as i32);
        match dfs(pr, s2, nodes, budget) {
            Outcome::Solvable(s) => return Outcome::Solvable(s),
            Outcome::Undecided => {
                undecided = true;
                if *nodes > budget {
                    return Outcome::Undecided;
                }
            }
            Outcome::Impossible => {}
        }
    }
    if undecided { Outcome::Undecided } else { Outcome::Impossible }
}

fn build(f: Fam, s: Sign, anc: &[(usize, i32, i32)], p: usize) -> Problem {
    let mut bycol: Vec<Vec<Expr>> = vec![Vec::new(); p];
    for &(pos, pl, ci) in anc {
        bycol[pos % p].push(key_expr(f, s, pl, ci));
    }
    let cols: Vec<Vec<Expr>> = bycol.into_iter().filter(|c| c.len() >= 2).collect();
    let mut deg = [0usize; 52];
    for c in &cols {
        for e in c {
            for &(_, v) in &e.terms {
                deg[v] += 1;
            }
        }
    }
    let mut order: Vec<usize> = (0..52).filter(|&v| deg[v] > 0).collect();
    order.sort_by(|a, b| deg[*b].cmp(&deg[*a]).then(a.cmp(b)));
    Problem { cols, order }
}

/// Complete a partial solution to full alphabets + keys and verify by forward
/// encryption of every anchor. Returns (alphabet as string, ok).
fn complete_and_verify(f: Fam, s: Sign, anc: &[(usize, i32, i32)], p: usize, st: &State) -> (String, bool) {
    let mut st = st.clone();
    for v in 0..52 {
        if st.val[v] < 0 {
            let g = v / 26;
            let x = (0..26).find(|&x| !st.used[g][x]).unwrap();
            st.val[v] = x as i8;
            st.used[g][x] = true;
        }
    }
    let ident: Vec<i32> = (0..26).collect();
    let pa: Vec<i32> = match f { Fam::Q1 | Fam::Q3 => (0..26).map(|i| st.val[i] as i32).collect(), Fam::Q2 => ident.clone() };
    let ca: Vec<i32> = match f { Fam::Q2 => (0..26).map(|i| st.val[26 + i] as i32).collect(), Fam::Q3 => pa.clone(), Fam::Q1 => ident.clone() };
    // inverse of cipher alphabet
    let mut cinv = vec![0i32; 26];
    for (l, &x) in ca.iter().enumerate() {
        cinv[x as usize] = l as i32;
    }
    // keys: solve from first anchor in each column (encryption-side, independent of Expr)
    let mut key = vec![0i32; p];
    let mut set = vec![false; p];
    for &(pos, pl, ci) in anc {
        let col = pos % p;
        if set[col] {
            continue;
        }
        // find k with comb(pa[pl], k) == ca[ci]
        let k = (0..26).find(|&k| comb(pa[pl as usize], k, s) == ca[ci as usize]).unwrap();
        key[col] = k;
        set[col] = true;
    }
    let mut ok = true;
    for &(pos, pl, ci) in anc {
        let idx = comb(pa[pl as usize], key[pos % p], s);
        if cinv[idx as usize] != ci {
            ok = false;
        }
    }
    // alphabet string: letters in order of index
    let shown = if f == Fam::Q2 { &ca } else { &pa };
    let mut inv = vec![b'?'; 26];
    for (l, &x) in shown.iter().enumerate() {
        inv[x as usize] = b'A' + l as u8;
    }
    (String::from_utf8(inv).unwrap(), ok)
}

fn run_cell(f: Fam, s: Sign, anc: &[(usize, i32, i32)], p: usize, budget: u64) -> (Outcome, u64) {
    let pr = build(f, s, anc, p);
    let st = State { val: [-1; 52], used: [[false; 26]; 2] };
    let mut nodes = 0;
    let o = dfs(&pr, st, &mut nodes, budget);
    (o, nodes)
}

fn encrypt_planted(f: Fam, s: Sign, pt: &[u8], pa: &[i32; 26], ca: &[i32; 26], key: &[i32]) -> Vec<u8> {
    let mut cinv = [0u8; 26];
    let id: [i32; 26] = core::array::from_fn(|i| i as i32);
    let (pa, ca) = match f { Fam::Q1 => (pa, &id), Fam::Q2 => (&id, ca), Fam::Q3 => (pa, pa) };
    for l in 0..26 {
        cinv[ca[l] as usize] = l as u8;
    }
    pt.iter().enumerate().map(|(i, &x)| cinv[comb(pa[x as usize], key[i % key.len()], s) as usize]).collect()
}

fn planted_plain(rng: &mut Rng) -> Vec<u8> {
    let mut pt: Vec<u8> = (0..97).map(|_| rng.below(26) as u8).collect();
    for (start, w) in RUNS {
        for (j, b) in w.bytes().enumerate() {
            pt[start + j] = b - b'A';
        }
    }
    pt
}


// ---------------- second, independent Q3 (Vig/variant) solver ----------------
// Branch on the key of each multi-anchor column; the difference constraints
// M(c) - M(p) = k are checked by weighted union-find (contradiction or two
// letters forced to one value), and at the leaf the components are packed
// into Z26 by exact backtracking. Variant Beaufort is Vigenere with k -> -k.
fn uf_find(par: &mut [usize; 26], off: &mut [i32; 26], x: usize) -> (usize, i32) {
    if par[x] == x { return (x, 0); }
    let (r, o) = uf_find(par, off, par[x]);
    par[x] = r;
    off[x] = md(off[x] + o);
    (r, off[x])
}
// returns None on contradiction/collision, else components as offset lists
fn uf_check(edges: &[(usize, usize, i32)]) -> Option<Vec<Vec<i32>>> {
    let mut par: [usize; 26] = core::array::from_fn(|i| i);
    let mut off = [0i32; 26]; // val(x) = val(root) + off[x]
    let mut touched = [false; 26];
    for &(a, b, d) in edges {
        // M(a) - M(b) = d
        touched[a] = true; touched[b] = true;
        let (ra, oa) = uf_find(&mut par, &mut off, a);
        let (rb, ob) = uf_find(&mut par, &mut off, b);
        if ra == rb {
            if md(oa - ob) != md(d) { return None; }
        } else {
            // attach rb under ra: val(b) = val(a) - d ; val(rb) = val(b) - ob = val(ra)+oa-d-ob
            par[rb] = ra;
            off[rb] = md(oa - d - ob);
        }
    }
    let mut comps: Vec<(usize, Vec<i32>)> = Vec::new();
    for x in 0..26 {
        if !touched[x] { continue; }
        let (r, o) = uf_find(&mut par, &mut off, x);
        match comps.iter_mut().find(|c| c.0 == r) {
            Some(c) => { if c.1.contains(&o) { return None; } c.1.push(o); }
            None => comps.push((r, vec![o])),
        }
    }
    Some(comps.into_iter().map(|c| c.1).collect())
}
fn pack(comps: &[Vec<i32>], i: usize, used: &mut [bool; 26], nodes: &mut u64) -> bool {
    *nodes += 1;
    if i == comps.len() { return true; }
    let shifts: Vec<i32> = if i == 0 { vec![0] } else { (0..26).collect() };
    for s in shifts {
        if comps[i].iter().all(|&o| !used[md(o + s) as usize]) {
            for &o in &comps[i] { used[md(o + s) as usize] = true; }
            if pack(comps, i + 1, used, nodes) { return true; }
            for &o in &comps[i] { used[md(o + s) as usize] = false; }
        }
    }
    false
}
// note: uf_check returning None inside q3k_rec via `?` means "this branch is impossible";
// that is handled by the wrapper below.
fn q3k_cell(anc: &[(usize, i32, i32)], p: usize, budget: u64) -> (Option<bool>, u64) {
    let mut bycol: Vec<Vec<(usize, usize)>> = vec![Vec::new(); p];
    for &(pos, pl, ci) in anc { bycol[pos % p].push((pl as usize, ci as usize)); }
    let mut cols: Vec<Vec<(usize, usize)>> = bycol.into_iter().filter(|c| c.len() >= 2).collect();
    // self-pair columns first (forced k=0), then by size
    cols.sort_by_key(|c| (!c.iter().any(|&(a, b)| a == b), std::cmp::Reverse(c.len())));
    let mut nodes = 0;
    let mut edges = Vec::new();
    let r = q3k_wrap(&cols, 0, &mut edges, true, &mut nodes, budget);
    (r, nodes)
}
fn q3k_wrap(cols: &[Vec<(usize, usize)>], ci: usize, edges: &mut Vec<(usize, usize, i32)>, first_free: bool, nodes: &mut u64, budget: u64) -> Option<bool> {
    q3k_rec2(cols, ci, edges, first_free, nodes, budget)
}
// Version without the `?` ambiguity: Some(false)=impossible, None=undecided.
fn q3k_rec2(cols: &[Vec<(usize, usize)>], ci: usize, edges: &mut Vec<(usize, usize, i32)>, first_free: bool, nodes: &mut u64, budget: u64) -> Option<bool> {
    *nodes += 1;
    if *nodes > budget { return None; }
    let comps = match uf_check(edges) { None => return Some(false), Some(c) => c };
    if ci == cols.len() {
        let mut comps = comps;
        comps.sort_by(|a, b| b.len().cmp(&a.len()));
        let mut used = [false; 26];
        return Some(pack(&comps, 0, &mut used, nodes));
    }
    let col = &cols[ci];
    let has_self = col.iter().any(|&(p, c)| p == c);
    let has_non = col.iter().any(|&(p, c)| p != c);
    if has_self && has_non { return Some(false); }
    let cand: Vec<i32> = if has_self { vec![0] } else if first_free { vec![1, 2, 13] } else { (1..26).collect() };
    let next_free = first_free && has_self;
    let mut any_undecided = false;
    for k in cand {
        let n0 = edges.len();
        for &(p, c) in col { if p != c { edges.push((c, p, k)); } }
        let r = q3k_rec2(cols, ci + 1, edges, next_free, nodes, budget);
        edges.truncate(n0);
        match r {
            Some(true) => return Some(true),
            None => { any_undecided = true; if *nodes > budget { return None; } }
            Some(false) => {}
        }
    }
    if any_undecided { None } else { Some(false) }
}

fn fam_name(f: Fam) -> &'static str { match f { Fam::Q1 => "Q1", Fam::Q2 => "Q2", Fam::Q3 => "Q3" } }
fn sign_name(s: Sign) -> &'static str { match s { Sign::Vig => "vig", Sign::Beau => "beau", Sign::Var => "var" } }

fn ranges(v: &[usize]) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let mut j = i;
        while j + 1 < v.len() && v[j + 1] == v[j] + 1 { j += 1; }
        if j == i { out.push(format!("{}", v[i])); } else { out.push(format!("{}-{}", v[i], v[j])); }
        i = j + 1;
    }
    out.join(",")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("k4");
    let ct = letters(CT);
    assert_eq!(ct.len(), 97);
    let anc = anchors(&ct);
    let fams = [(Fam::Q1, Sign::Vig), (Fam::Q1, Sign::Beau), (Fam::Q1, Sign::Var), (Fam::Q2, Sign::Vig), (Fam::Q2, Sign::Beau), (Fam::Q2, Sign::Var), (Fam::Q3, Sign::Vig), (Fam::Q3, Sign::Var)];
    match mode {
        "k4" => {
            let budget: u64 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(2_000_000_000);
            // general periodic
            let mut imp = Vec::new();
            let mut untestable = Vec::new();
            for p in 1..=96 {
                if !gps_testable(&anc, p) { untestable.push(p); }
                if !gps_fits(&anc, p) { imp.push(p); }
            }
            println!("{{\"gps_impossible\":\"{}\",\"gps_untestable\":\"{}\"}}", ranges(&imp), ranges(&untestable));
            for &(f, s) in &fams {
                let mut imp = Vec::new();
                let mut und = Vec::new();
                let mut wit = Vec::new();
                let t0 = Instant::now();
                let mut maxnodes = 0;
                for p in 1..=96 {
                    let (o, n) = run_cell(f, s, &anc, p, budget);
                    maxnodes = maxnodes.max(n);
                    match o {
                        Outcome::Impossible => imp.push(p),
                        Outcome::Undecided => und.push(p),
                        Outcome::Solvable(st) => {
                            let (alpha, ok) = complete_and_verify(f, s, &anc, p, &st);
                            assert!(ok, "witness failed {:?} {:?} {}", f, s, p);
                            wit.push(format!("\"{}\":\"{}\"", p, alpha));
                        }
                    }
                }
                println!("{{\"family\":\"{}\",\"sign\":\"{}\",\"impossible\":\"{}\",\"undecided\":\"{}\",\"max_nodes\":{},\"secs\":{:.2},\"witnesses\":{{{}}}}}", fam_name(f), sign_name(s), ranges(&imp), ranges(&und), maxnodes, t0.elapsed().as_secs_f64(), wit.join(","));
            }
            // Q3 Vig self-encryption rule: column with a self pair (p==c) and a non-self pair
            let mut selfrule = Vec::new();
            for p in 1..=96 {
                let mut hit = None;
                for a in &anc { if a.1 == a.2 {
                    for b in &anc { if b.1 != b.2 && b.0 % p == a.0 % p { hit = Some((a.0, b.0)); break; } }
                } if hit.is_some() { break; } }
                if let Some((a, b)) = hit { selfrule.push(format!("\"{}\":[{},{}]", p, a, b)); }
            }
            println!("{{\"q3vig_selfrule_zero_based_pairs\":{{{}}}}}", selfrule.join(","));
        }
        "planted" => {
            let n: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(300);
            let budget = 50_000_000u64;
            let mut rng = Rng(0xA0A0_5EED);
            // general periodic
            let mut acc = 0;
            for _ in 0..n {
                let p = 1 + rng.below(96);
                let pt = planted_plain(&mut rng);
                let alphs: Vec<[i32; 26]> = (0..p).map(|_| rng.perm26()).collect();
                let ctp: Vec<u8> = pt.iter().enumerate().map(|(i, &x)| alphs[i % p][x as usize] as u8).collect();
                if gps_fits(&anchors(&ctp), p) { acc += 1; }
            }
            println!("{{\"planted\":\"gps\",\"accepted\":{},\"of\":{}}}", acc, n);
            for &(f, s) in &fams {
                for (lo, hi) in [(1usize, 26usize), (27, 96)] {
                    let mut acc = 0; let mut und = 0;
                    for _ in 0..n {
                        let p = lo + rng.below(hi - lo + 1);
                        let pt = planted_plain(&mut rng);
                        let pa = rng.perm26();
                        let ca = rng.perm26();
                        let key: Vec<i32> = (0..p).map(|_| rng.below(26) as i32).collect();
                        let ctp = encrypt_planted(f, s, &pt, &pa, &ca, &key);
                        let a2 = anchors(&ctp);
                        match run_cell(f, s, &a2, p, budget).0 {
                            Outcome::Solvable(st) => { let (_, ok) = complete_and_verify(f, s, &a2, p, &st); assert!(ok); acc += 1; }
                            Outcome::Undecided => und += 1,
                            Outcome::Impossible => {}
                        }
                    }
                    println!("{{\"planted\":\"{}-{}\",\"periods\":\"{}-{}\",\"accepted\":{},\"undecided\":{},\"of\":{}}}", fam_name(f), sign_name(s), lo, hi, acc, und, n);
                }
            }
            // random rejection
            for &p in &[1usize, 3, 5, 8, 13, 19, 24, 26, 30, 41] {
                let mut rej = vec![0usize; fams.len() + 1];
                let mut und = vec![0usize; fams.len() + 1];
                for _ in 0..200 {
                    let rc: Vec<u8> = (0..97).map(|_| rng.below(26) as u8).collect();
                    let a2 = anchors(&rc);
                    if !gps_fits(&a2, p) { rej[0] += 1; }
                    for (fi, &(f, s)) in fams.iter().enumerate() {
                        match run_cell(f, s, &a2, p, 2_000_000).0 {
                            Outcome::Impossible => rej[fi + 1] += 1,
                            Outcome::Undecided => und[fi + 1] += 1,
                            _ => {}
                        }
                    }
                }
                println!("{{\"random_reject_period\":{},\"of\":200,\"gps\":{},\"Q1vig\":{},\"Q1beau\":{},\"Q1var\":{},\"Q2vig\":{},\"Q2beau\":{},\"Q2var\":{},\"Q3vig\":{},\"Q3var\":{},\"undecided\":{:?}}}", p, rej[0], rej[1], rej[2], rej[3], rej[4], rej[5], rej[6], rej[7], rej[8], und);
            }
        }
        "null" => {
            let budget: u64 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(2_000_000);
            let pmax: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(96);
            // counts of shuffles for which each cell is solvable (fits)
            let mut fit = vec![vec![0usize; pmax + 1]; fams.len() + 1];
            let mut und = vec![vec![0usize; pmax + 1]; fams.len() + 1];
            for seed in 1..=200u64 {
                let mut v = ct.clone();
                Rng(seed).shuffle(&mut v);
                let a2 = anchors(&v);
                for p in 1..=pmax {
                    if gps_fits(&a2, p) { fit[0][p] += 1; }
                    for (fi, &(f, s)) in fams.iter().enumerate() {
                        if f == Fam::Q3 { continue; } // Q3 null via the q3k mode
                        if f != Fam::Q3 && s != Sign::Vig { continue; }
                        match run_cell(f, s, &a2, p, budget).0 {
                            Outcome::Solvable(_) => fit[fi + 1][p] += 1,
                            Outcome::Undecided => und[fi + 1][p] += 1,
                            _ => {}
                        }
                    }
                }
            }
            let names = ["gps", "Q1vig", "Q1beau", "Q1var", "Q2vig", "Q2beau", "Q2var", "Q3vig", "Q3var"];
            for (i, nm) in names.iter().enumerate() {
                let f: Vec<String> = (1..=pmax).map(|p| format!("{}", fit[i][p])).collect();
                let u: Vec<String> = (1..=pmax).map(|p| format!("{}", und[i][p])).collect();
                println!("{{\"null\":\"{}\",\"fit_by_period_1..\":[{}],\"undecided\":[{}]}}", nm, f.join(","), u.join(","));
            }
        }

        "q3k" => {
            let budget: u64 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(2_000_000_000);
            let what = args.get(3).map(|s| s.as_str()).unwrap_or("k4");
            if what == "k4" {
                let mut imp = Vec::new(); let mut und = Vec::new(); let mut sol = Vec::new();
                for p in 1..=96 {
                    let t0 = Instant::now();
                    let (r, n) = q3k_cell(&anc, p, budget);
                    match r { Some(true) => sol.push(p), Some(false) => imp.push(p), None => und.push(p) }
                    eprintln!("p={} r={:?} nodes={} secs={:.2}", p, r, n, t0.elapsed().as_secs_f64());
                }
                println!("{{\"q3k_vig\":true,\"impossible\":\"{}\",\"solvable\":\"{}\",\"undecided\":\"{}\"}}", ranges(&imp), ranges(&sol), ranges(&und));
            } else if what == "planted" {
                let mut rng = Rng(0xBEEF_0003);
                let mut acc = 0; let mut und = 0; let n = 300;
                for _ in 0..n {
                    let p = 1 + rng.below(96);
                    let pt = planted_plain(&mut rng);
                    let pa = rng.perm26();
                    let key: Vec<i32> = (0..p).map(|_| rng.below(26) as i32).collect();
                    let ctp = encrypt_planted(Fam::Q3, Sign::Vig, &pt, &pa, &pa, &key);
                    match q3k_cell(&anchors(&ctp), p, budget).0 { Some(true) => acc += 1, None => und += 1, _ => {} }
                }
                println!("{{\"q3k_planted_accepted\":{},\"undecided\":{},\"of\":{}}}", acc, und, n);
                for &p in &[1usize, 5, 8, 13, 19, 24, 30, 41] {
                    let mut rej = 0; let mut und = 0;
                    for _ in 0..200 {
                        let rc: Vec<u8> = (0..97).map(|_| rng.below(26) as u8).collect();
                        match q3k_cell(&anchors(&rc), p, budget).0 { Some(false) => rej += 1, None => und += 1, _ => {} }
                    }
                    println!("{{\"q3k_random_reject_period\":{},\"rejected\":{},\"undecided\":{},\"of\":200}}", p, rej, und);
                }
            } else {
                // shuffle null
                let mut fit = vec![0usize; 97]; let mut undv = vec![0usize; 97];
                for seed in 1..=200u64 {
                    let mut v = ct.clone();
                    Rng(seed).shuffle(&mut v);
                    let a2 = anchors(&v);
                    for p in 1..=96 {
                        match q3k_cell(&a2, p, budget).0 { Some(true) => fit[p] += 1, None => undv[p] += 1, _ => {} }
                    }
                }
                let f: Vec<String> = (1..=96).map(|p| fit[p].to_string()).collect();
                let u: Vec<String> = (1..=96).map(|p| undv[p].to_string()).collect();
                println!("{{\"null\":\"Q3vig_k\",\"fit_by_period_1..\":[{}],\"undecided\":[{}]}}", f.join(","), u.join(","));
            }
        }
        _ => panic!("mode"),
    }
}
