// Verifier's independent brute force for H9-04: every (tableau, m, s, b, a) is enciphered FORWARD at the 24
// anchors and compared with the ciphertext letter. No residue / implied-key shortcut.
use std::thread;
const KW: [&str; 36] = ["KRYPTOS","PALIMPSEST","ABSCISSA","IQLUSION","UNDERGRUUND","DIGETAL","SHADOW","LUCID",
"MEMORY","INVISIBLE","LAYERTWO","SANBORN","SCHEIDT","LANGLEY","BERLIN","CLOCK","BERLINCLOCK","WORLDCLOCK",
"WELTZEITUHR","URANIA","ALEXANDERPLATZ","MENGENLEHREUHR","NORTHEAST","EASTNORTHEAST","COMPASS","LODESTONE",
"MAGNETIC","EGYPT","CAIRO","GIZA","PYRAMID","TUTANKHAMUN","CARTER","HOWARDCARTER","BERLINWALL","ENIGMA"];
fn order(w: &str) -> [u8; 26] {
    let mut v: Vec<u8> = Vec::new();
    for x in w.bytes().map(|b| b - b'A').chain(0..26u8) { if !v.contains(&x) { v.push(x); } }
    v.try_into().unwrap()
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let ct: Vec<u8> = args.get(1).map(|s| s.as_str()).unwrap_or("OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR").bytes().map(|b| b - b'A').collect();
    let only12 = args.get(2).map(|s| s == "sub12").unwrap_or(false);
    assert_eq!(ct.len(), 97);
    let mut anch: Vec<(usize, u8)> = Vec::new();
    for (i, ch) in "EASTNORTHEAST".bytes().enumerate() { anch.push((21 + i, ch - b'A')); }
    for (i, ch) in "BERLINCLOCK".bytes().enumerate() { anch.push((63 + i, ch - b'A')); }
    let mut alph: Vec<(String, [u8; 26])> = vec![("standard".into(), order(""))];
    for w in KW.iter() { let o = order(w); if !alph.iter().any(|(_, a)| *a == o) { alph.push((w.to_lowercase(), o)); } }
    assert_eq!(alph.len(), 37);
    // tableaux in all_tableaux() order; encryption table enc[k][p] = cipher letter
    let mut tabs: Vec<(String, [[u8; 26]; 26])> = Vec::new();
    for (pn, po) in &alph { for (cn, co) in &alph { for sg in 0..3 {
        if only12 && !((pn == "standard" || pn == "kryptos") && (cn == "standard" || cn == "kryptos")) { continue; }
        let mut ppos = [0u8; 26]; for (i, &x) in po.iter().enumerate() { ppos[x as usize] = i as u8; }
        let mut cpos = [0u8; 26]; for (i, &x) in co.iter().enumerate() { cpos[x as usize] = i as u8; }
        let mut enc = [[0u8; 26]; 26];
        for k in 0..26i32 { for p in 0..26usize {
            let pi = ppos[p] as i32;
            let ci = match sg { 0 => pi + k, 1 => k - pi, _ => pi - k }.rem_euclid(26);
            enc[k as usize][p] = co[ci as usize];
            // check against literal Sign::key
            let c = enc[k as usize][p]; let (pp, cc) = (ppos[p] as i32, cpos[c as usize] as i32);
            let kk = match sg { 0 => (cc + 26 - pp) % 26, 1 => (cc + pp) % 26, _ => (pp + 26 - cc) % 26 };
            assert_eq!(kk, k);
        }}
        let sname = ["vigenere", "beaufort", "variant-beaufort"][sg];
        tabs.push((format!("{} pt={} ct={}", sname, pn, cn), enc));
    }}}
    if !only12 { assert_eq!(tabs.len(), 4107); }
    let nthreads = 10;
    let tabs = std::sync::Arc::new(tabs);
    let anch = std::sync::Arc::new(anch);
    let ct = std::sync::Arc::new(ct);
    let mut hs = Vec::new();
    for t in 0..nthreads {
        let (tabs, anch, ct) = (tabs.clone(), anch.clone(), ct.clone());
        hs.push(thread::spawn(move || {
            let mut hist = [0u64; 25];
            let mut hits: Vec<(usize, usize, usize, usize, usize, usize)> = Vec::new(); // score>=10 or full
            let mut ti = t;
            while ti < tabs.len() {
                let enc = &tabs[ti].1;
                for m in 2..=48usize { for s in 0..m { for b in 1..=25usize { for a in 0..26usize {
                    let mut sc = 0usize;
                    for &(q, p) in anch.iter() {
                        let k = (a + b * ((q + s) / m)) % 26;
                        if enc[k][p as usize] == ct[q] { sc += 1; }
                    }
                    hist[sc] += 1;
                    if sc >= 10 { hits.push((ti, m, s, b, a, sc)); }
                }}}}
                ti += nthreads;
            }
            (hist, hits)
        }));
    }
    let mut hist = [0u64; 25];
    let mut hits = Vec::new();
    for h in hs { let (hh, ht) = h.join().unwrap(); for i in 0..25 { hist[i] += hh[i]; } hits.extend(ht); }
    hits.sort();
    let total: u64 = hist.iter().sum();
    println!("{{\"configs\": {}, \"hist\": {:?}, \"hits_ge10\": [", total, hist);
    for (i, (ti, m, s, b, a, sc)) in hits.iter().enumerate() {
        println!("{}{{\"tab\": {}, \"label\": \"{}\", \"m\": {}, \"s\": {}, \"b\": {}, \"a\": {}, \"score\": {}}}", if i > 0 { "," } else { "" }, ti, tabs[*ti].0, m, s, b, a, sc);
    }
    println!("]}}");
}
