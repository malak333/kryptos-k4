//! Second, independent exact solver: CRT split Z26 = GF(13) x GF(2).
//! Y = X mod 13 enumerated over the GF(13) solution space (free variables),
//! each Y value used at most twice; equal-Y pairs force Z_x xor Z_y = 1 in an
//! incremental GF(2) system together with the equations mod 2.
use crate::Eq;

fn inv13(a: i64) -> i64 {
    (1..13).find(|&x| (a * x).rem_euclid(13) == 1).unwrap()
}

pub enum CrtRes {
    Sol([u8; 26]),
    Imp,
    Und,
}

struct St {
    n: usize,
    // pivot var -> (rhs, coefs on free vars)
    piv_rows: Vec<(usize, i64, Vec<(usize, i64)>)>,
    order: Vec<usize>,           // free vars in search order
    newly: Vec<Vec<usize>>,      // per step: pivot-row indices determined at that step
    first_sym: bool,
    nodes: u64,
    budget: u64,
}

fn gf2_insert(basis: &mut [u32; 26], mut row: u32, n: usize) -> bool {
    for b in 0..n {
        if row >> b & 1 == 1 {
            if basis[b] != 0 {
                row ^= basis[b];
            } else {
                basis[b] = row;
                return true;
            }
        }
    }
    row >> 26 & 1 == 0
}

fn gf2_solve(basis: &[u32; 26], n: usize) -> [u8; 26] {
    let mut z = [0u8; 26];
    for b in (0..n).rev() {
        let r = basis[b];
        if r != 0 {
            let mut v = (r >> 26 & 1) as u8;
            for j in b + 1..n {
                if r >> j & 1 == 1 {
                    v ^= z[j];
                }
            }
            z[b] = v;
        }
    }
    z
}

pub fn solve_crt(eqs: &[Eq], budget: u64, symmetry: bool) -> (CrtRes, u64) {
    let mut vars: Vec<usize> = eqs.iter().flat_map(|e| e.vars.iter().map(|x| x.0)).collect();
    vars.sort();
    vars.dedup();
    let n = vars.len();
    if n == 0 {
        return (CrtRes::Sol([255; 26]), 0);
    }
    let idx = |l: usize| vars.iter().position(|&v| v == l).unwrap();
    // GF(13) matrix: sum a_j Y_j = -cst
    let mut m: Vec<Vec<i64>> = eqs
        .iter()
        .map(|e| {
            let mut r = vec![0i64; n + 1];
            for &(l, a) in &e.vars {
                r[idx(l)] = (r[idx(l)] + a).rem_euclid(13);
            }
            r[n] = (-e.cst).rem_euclid(13);
            r
        })
        .collect();
    let mut pivcol = Vec::new();
    let mut row = 0;
    for col in 0..n {
        let Some(pr) = (row..m.len()).find(|&r| m[r][col] != 0) else { continue };
        m.swap(row, pr);
        let iv = inv13(m[row][col]);
        for j in 0..=n {
            m[row][j] = (m[row][j] * iv).rem_euclid(13);
        }
        for r in 0..m.len() {
            if r != row && m[r][col] != 0 {
                let f = m[r][col];
                for j in 0..=n {
                    m[r][j] = (m[r][j] - f * m[row][j]).rem_euclid(13);
                }
            }
        }
        pivcol.push(col);
        row += 1;
    }
    for r in row..m.len() {
        if m[r][n] != 0 {
            return (CrtRes::Imp, 0);
        }
    }
    let free: Vec<usize> = (0..n).filter(|c| !pivcol.contains(c)).collect();
    let piv_rows: Vec<(usize, i64, Vec<(usize, i64)>)> = pivcol
        .iter()
        .enumerate()
        .map(|(r, &pc)| {
            let deps: Vec<(usize, i64)> = free.iter().filter(|&&f| m[r][f] != 0).map(|&f| (f, m[r][f])).collect();
            (pc, m[r][n], deps)
        })
        .collect();
    // greedy order of free vars: maximize newly determined pivot rows
    let mut order = Vec::new();
    let mut chosen = vec![false; n];
    while order.len() < free.len() {
        let mut best = None;
        let mut bscore = -1i64;
        for &f in &free {
            if chosen[f] {
                continue;
            }
            let score: i64 = piv_rows
                .iter()
                .filter(|(_, _, deps)| deps.iter().any(|d| d.0 == f) && deps.iter().all(|d| d.0 == f || chosen[d.0]))
                .count() as i64
                * 100
                + piv_rows.iter().filter(|(_, _, deps)| deps.iter().any(|d| d.0 == f)).count() as i64;
            if score > bscore {
                bscore = score;
                best = Some(f);
            }
        }
        let f = best.unwrap();
        chosen[f] = true;
        order.push(f);
    }
    let pos_in_order: Vec<usize> = {
        let mut p = vec![usize::MAX; n];
        for (i, &f) in order.iter().enumerate() {
            p[f] = i;
        }
        p
    };
    let mut newly = vec![Vec::new(); order.len().max(1)];
    let mut const_rows = Vec::new();
    for (ri, (_, _, deps)) in piv_rows.iter().enumerate() {
        if deps.is_empty() {
            const_rows.push(ri);
        } else {
            let last = deps.iter().map(|d| pos_in_order[d.0]).max().unwrap();
            newly[last].push(ri);
        }
    }
    let homogeneous13 = eqs.iter().all(|e| e.cst.rem_euclid(13) == 0);
    // GF(2) base system
    let mut basis = [0u32; 26];
    for e in eqs {
        let mut r = 0u32;
        for &(l, a) in &e.vars {
            if a.rem_euclid(2) == 1 {
                r ^= 1 << idx(l);
            }
        }
        if e.cst.rem_euclid(2) == 1 {
            r ^= 1 << 26;
        }
        if !gf2_insert(&mut basis, r, n) {
            return (CrtRes::Imp, 0);
        }
    }
    let mut st = St { n, piv_rows, order, newly, first_sym: symmetry && homogeneous13, nodes: 0, budget };
    let mut y = [255u8; 26];
    let mut holder = [[255u8; 2]; 13];
    // constant pivot rows
    for &ri in &const_rows {
        let (pc, rhs, _) = &st.piv_rows[ri];
        let v = *rhs as usize;
        if !place(*pc, v, &mut y, &mut holder, &mut basis, n) {
            return (CrtRes::Imp, 0);
        }
    }
    let r = rec(&mut st, 0, &mut y, holder, basis);
    let nodes = st.nodes;
    match r {
        Some(Ok((yy, bb))) => {
            let z = gf2_solve(&bb, n);
            let mut sol = [255u8; 26];
            for i in 0..n {
                let yv = yy[i];
                sol[vars[i]] = if yv % 2 == z[i] { yv } else { yv + 13 };
            }
            (CrtRes::Sol(sol), nodes)
        }
        Some(Err(())) => (CrtRes::Und, nodes),
        None => (CrtRes::Imp, nodes),
    }
}

fn place(var: usize, v: usize, y: &mut [u8; 26], holder: &mut [[u8; 2]; 13], basis: &mut [u32; 26], n: usize) -> bool {
    y[var] = v as u8;
    if holder[v][0] == 255 {
        holder[v][0] = var as u8;
        true
    } else if holder[v][1] == 255 {
        holder[v][1] = var as u8;
        let other = holder[v][0] as usize;
        gf2_insert(basis, (1 << var) | (1 << other) | (1 << 26), n)
    } else {
        false
    }
}

type Found = Result<([u8; 26], [u32; 26]), ()>;

fn rec(st: &mut St, step: usize, y: &mut [u8; 26], holder: [[u8; 2]; 13], basis: [u32; 26]) -> Option<Found> {
    st.nodes += 1;
    if st.nodes > st.budget {
        return Some(Err(()));
    }
    if step == st.order.len() {
        return Some(Ok((*y, basis)));
    }
    let f = st.order[step];
    let vals: Vec<usize> = if step == 0 && st.first_sym { vec![0, 1] } else { (0..13).collect() };
    for v in vals {
        let mut h = holder;
        let mut b = basis;
        let mut ok = place(f, v, y, &mut h, &mut b, st.n);
        if ok {
            for k in 0..st.newly[step].len() {
                let ri = st.newly[step][k];
                let (pc, rhs, deps) = &st.piv_rows[ri];
                let mut val = *rhs;
                for &(d, c) in deps {
                    val -= c * y[d] as i64;
                }
                let val = val.rem_euclid(13) as usize;
                if !place(*pc, val, y, &mut h, &mut b, st.n) {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            match rec(st, step + 1, y, h, b) {
                Some(r) => return Some(r),
                None => {}
            }
        }
    }
    None
}
