// H9-07 Chaocipher scanner: all (74 x 26)^2 initial wheel pairs, full 24-anchor count.
// usage: chaoscan <alphabets.txt> <CT> <anchors "pos:LETTERS,pos:LETTERS" 0-based> [maxlist]
use std::env; use std::fs;
fn rot(w: &[u8;26], i: usize) -> [u8;26] { let mut o=[0u8;26]; for k in 0..26 { o[k]=w[(i+k)%26]; } o }
#[inline] fn perm_left(w: &mut [u8;26], pos_c: usize) {
    let r = rot(w, pos_c); let x = r[1];
    let mut o = r; for k in 1..13 { o[k]=r[k+1]; } o[13]=x; *w=o;
}
#[inline] fn perm_right(w: &mut [u8;26], pos_p: usize) {
    let r = rot(w, (pos_p+1)%26); let x = r[2];
    let mut o = r; for k in 2..13 { o[k]=r[k+1]; } o[13]=x; *w=o;
}
fn main() {
    let a: Vec<String> = env::args().collect();
    let alph: Vec<(String,[u8;26])> = fs::read_to_string(&a[1]).unwrap().lines().map(|l| {
        let mut it=l.split_whitespace(); let n=it.next().unwrap().to_string();
        let s=it.next().unwrap().as_bytes(); let mut w=[0u8;26]; for k in 0..26 { w[k]=s[k]-b'A'; } (n,w)}).collect();
    let ct: Vec<u8> = a[2].bytes().map(|b| b-b'A').collect();
    let mut anchor = vec![255u8; ct.len()];
    for part in a[3].split(',') { let mut it=part.split(':'); let s: usize=it.next().unwrap().parse().unwrap();
        for (i,b) in it.next().unwrap().bytes().enumerate() { anchor[s+i]=b-b'A'; } }
    let maxlist: usize = if a.len()>4 { a[4].parse().unwrap() } else { 50 };
    let last = (0..ct.len()).filter(|&i| anchor[i]!=255).max().unwrap();
    let nanch = anchor.iter().filter(|&&x| x!=255).count();
    let mut hist = vec![0u64; nanch+1]; let mut best=0usize; let mut bestlist: Vec<String>=vec![];
    let mut configs=0u64;
    for (nl,bl) in &alph { for rl in 0..26 { let l0=rot(bl,rl);
      for (nr,br) in &alph { for rr in 0..26 { let r0=rot(br,rr);
        configs+=1;
        let (mut l, mut r) = (l0, r0);
        let mut posl=[0usize;26]; let mut score=0usize; let mut pt=Vec::with_capacity(last+1);
        for i in 0..=last {
            for k in 0..26 { posl[l[k] as usize]=k; }
            let j = posl[ct[i] as usize]; let p = r[j]; pt.push(p);
            if anchor[i]==p { score+=1; }
            perm_left(&mut l, j);
            perm_right(&mut r, j); // p sits at index j of the right wheel
        }
        hist[score]+=1;
        let tag = format!("{} {} {} {} {}", nl, rl, nr, rr, pt.iter().map(|&x|(x+b'A') as char).collect::<String>());
        if score>best { best=score; bestlist.clear(); }
        if score==best && bestlist.len()<maxlist { bestlist.push(tag.clone()); }
        if score==nanch { println!("FULL {}", tag); }
      }}}}
    println!("configs {}", configs); println!("best {}", best);
    println!("hist {}", hist.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" "));
    for t in &bestlist { println!("BEST {}", t); }
}
