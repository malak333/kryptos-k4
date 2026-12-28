//! Exact solver for  sum coefs * X(letter) + k == 0 (mod 26)  with X injective,
//! split by the Chinese remainder theorem: Z26 = Z13 x Z2.
//!
//! X is injective iff no two letters agree both mod 13 and mod 2. The search
//! branches only on residues mod 13 (each residue class may hold at most two
//! letters), with per-constraint forward checking mod 13. Parity is linear:
//! the constraints reduced mod 2, plus  x_a + x_b = 1 (mod 2)  for every pair of
//! letters sharing a residue, form a GF(2) system kept in an incremental XOR
//! basis, so a branch dies as soon as its parity system is inconsistent. A full
//! residue assignment with a consistent parity system is a solution (CRT), so
//! the search is exact.
//!
//! Symmetry: if every constant is 0 mod 13 (homogeneous, e.g. cell d), scaling
//! all residues by a nonzero u in GF(13) maps solutions to solutions and leaves
//! parity unchanged; the first branched letter is then restricted to residue
//! 0 or 1. This removes only images of other branches, so it stays exact.

use crate::Con;

pub const UN: u8 = u8::MAX;

#[derive(Clone, Copy)]
struct C13 {
    vars: [u8; 3],
    coefs: [u8; 3],
    n: u8,
    k: u8,
}

pub struct Crt {
    cons13: Vec<C13>,
    adj: Vec<Vec<usize>>,
    order: Vec<u8>,
    homogeneous: bool,
    res: [u8; 26],
    class_members: [[u8; 2]; 13],
    class_count: [u8; 13],
    trail: Vec<u8>,
    queue: Vec<u8>,
    // GF(2) XOR basis: basis[bit] = (row, rhs), row has highest set bit `bit`.
    basis: [(u32, u8); 26],
    basis_trail: Vec<usize>,
    pub nodes: u64,
    budget: u64,
    inv13: [u8; 13],
    base_ok: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum St {
    Sat,
    Unsat,
    Budget,
}

impl Crt {
    pub fn new(cons: &[Con], budget: u64) -> Self {
        let mut inv13 = [0u8; 13];
        for a in 1..13u8 {
            inv13[a as usize] = (1..13u8).find(|&x| (a as u32 * x as u32) % 13 == 1).unwrap();
        }
        let mut involved = [false; 26];
        let mut cons13 = Vec::new();
        let mut rows2: Vec<(u32, u8)> = Vec::new();
        let mut homogeneous = true;
        for c in cons {
            let mut d = C13 { vars: [0; 3], coefs: [0; 3], n: 0, k: c.k % 13 };
            let mut row = 0u32;
            for t in 0..c.n as usize {
                involved[c.vars[t] as usize] = true;
                let a13 = c.coefs[t] % 13;
                if a13 != 0 {
                    d.vars[d.n as usize] = c.vars[t];
                    d.coefs[d.n as usize] = a13;
                    d.n += 1;
                }
                if c.coefs[t] % 2 == 1 {
                    row ^= 1 << c.vars[t];
                }
            }
            if d.k != 0 {
                homogeneous = false;
            }
            if d.n > 0 {
                cons13.push(d);
            } else if d.k != 0 {
                // 0 == k (mod 13) with k != 0: contradiction, recorded below.
                cons13.push(d);
            }
            rows2.push((row, c.k % 2));
        }
        let mut adj = vec![Vec::new(); 26];
        let mut degree = [0usize; 26];
        for (ci, c) in cons13.iter().enumerate() {
            for t in 0..c.n as usize {
                adj[c.vars[t] as usize].push(ci);
                degree[c.vars[t] as usize] += 1;
            }
        }
        let invl: Vec<u8> = (0..26u8).filter(|&l| involved[l as usize]).collect();
        let mut chosen = [false; 26];
        let mut order = Vec::new();
        while order.len() < invl.len() {
            let mut best: Option<(usize, usize, u8)> = None;
            for &l in &invl {
                if chosen[l as usize] {
                    continue;
                }
                let shared = adj[l as usize]
                    .iter()
                    .filter(|&&ci| {
                        let c = &cons13[ci];
                        (0..c.n as usize).any(|t| chosen[c.vars[t] as usize])
                    })
                    .count();
                if best.is_none_or(|b| (shared, degree[l as usize]) > (b.0, b.1)) {
                    best = Some((shared, degree[l as usize], l));
                }
            }
            let l = best.unwrap().2;
            chosen[l as usize] = true;
            order.push(l);
        }
        let mut s = Crt {
            cons13,
            adj,
            order,
            homogeneous,
            res: [UN; 26],
            class_members: [[UN; 2]; 13],
            class_count: [0; 13],
            trail: Vec::new(),
            queue: Vec::new(),
            basis: [(0, 0); 26],
            basis_trail: Vec::new(),
            nodes: 0,
            budget,
            inv13,
            base_ok: true,
        };
        for (row, rhs) in rows2 {
            if !s.add_parity(row, rhs) {
                s.base_ok = false;
            }
        }
        s.basis_trail.clear(); // base rows are permanent
        s
    }

    fn add_parity(&mut self, mut row: u32, mut rhs: u8) -> bool {
        while row != 0 {
            let bit = 31 - row.leading_zeros() as usize;
            let (b, r) = self.basis[bit];
            if b == 0 {
                self.basis[bit] = (row, rhs);
                self.basis_trail.push(bit);
                return true;
            }
            row ^= b;
            rhs ^= r;
        }
        rhs == 0
    }

    fn set(&mut self, v: u8, r: u8) -> bool {
        let cur = self.res[v as usize];
        if cur != UN {
            return cur == r;
        }
        let cnt = self.class_count[r as usize];
        if cnt >= 2 {
            return false;
        }
        if cnt == 1 {
            let w = self.class_members[r as usize][0];
            if !self.add_parity((1u32 << v) | (1u32 << w), 1) {
                return false;
            }
        }
        self.class_members[r as usize][cnt as usize] = v;
        self.class_count[r as usize] += 1;
        self.res[v as usize] = r;
        self.trail.push(v);
        self.queue.push(v);
        true
    }

    fn undo(&mut self, mark: usize, bmark: usize) {
        while self.trail.len() > mark {
            let v = self.trail.pop().unwrap();
            let r = self.res[v as usize];
            self.class_count[r as usize] -= 1;
            self.class_members[r as usize][self.class_count[r as usize] as usize] = UN;
            self.res[v as usize] = UN;
        }
        while self.basis_trail.len() > bmark {
            let bit = self.basis_trail.pop().unwrap();
            self.basis[bit] = (0, 0);
        }
    }

    fn check(&mut self, ci: usize) -> bool {
        let c = self.cons13[ci];
        let mut sum = c.k as u32;
        let mut unknown = 0;
        let mut cnt = 0;
        for t in 0..c.n as usize {
            let x = self.res[c.vars[t] as usize];
            if x == UN {
                cnt += 1;
                unknown = t;
            } else {
                sum += c.coefs[t] as u32 * x as u32;
            }
        }
        sum %= 13;
        match cnt {
            0 => sum == 0,
            1 => {
                let target = (13 - sum) % 13;
                let x = (target * self.inv13[c.coefs[unknown] as usize] as u32) % 13;
                self.set(c.vars[unknown], x as u8)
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

    fn dfs(&mut self, depth: usize) -> Result<bool, ()> {
        let Some(&v) = self.order.iter().find(|&&v| self.res[v as usize] == UN) else {
            return Ok(true);
        };
        let top = if depth == 0 && self.homogeneous { 2 } else { 13 };
        for r in 0..top as u8 {
            if self.class_count[r as usize] >= 2 {
                continue;
            }
            self.nodes += 1;
            if self.nodes > self.budget {
                return Err(());
            }
            let (mark, bmark) = (self.trail.len(), self.basis_trail.len());
            if self.set(v, r) && self.propagate() && self.dfs(depth + 1)? {
                return Ok(true);
            }
            self.queue.clear();
            self.undo(mark, bmark);
        }
        Ok(false)
    }

    pub fn solve(&mut self) -> St {
        if !self.base_ok {
            return St::Unsat;
        }
        for ci in 0..self.cons13.len() {
            if !self.check(ci) || !self.propagate() {
                return St::Unsat;
            }
        }
        match self.dfs(0) {
            Ok(true) => St::Sat,
            Ok(false) => St::Unsat,
            Err(()) => St::Budget,
        }
    }

    /// Full values (0..25) for involved letters after a Sat, via back-substitution.
    pub fn witness(&self) -> [u8; 26] {
        let mut parity = [0u8; 26];
        let mut assigned = [false; 26];
        // Solve basis from low pivot to high: row pivot = highest bit; lower bits first.
        for bit in 0..26 {
            let (row, rhs) = self.basis[bit];
            if row == 0 {
                continue;
            }
            let mut val = rhs;
            for b in 0..bit {
                if row & (1 << b) != 0 {
                    if !assigned[b] {
                        assigned[b] = true; // free variable, parity 0
                    }
                    val ^= parity[b];
                }
            }
            parity[bit] = val;
            assigned[bit] = true;
        }
        let mut out = [UN; 26];
        for l in 0..26 {
            let r = self.res[l];
            if r != UN {
                out[l] = if r % 2 == parity[l] { r } else { r + 13 };
            }
        }
        out
    }
}
