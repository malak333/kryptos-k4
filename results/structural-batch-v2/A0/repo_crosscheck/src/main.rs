//! Cross-check only: run the repo's own functions over periods the repo never
//! evaluated (49..96 for general substitution, 27..96 for Quagmire I/II), to
//! compare with the independent Python audit. Not used to derive any A0 fact.
use kryptos_k4::eliminate::{anchor_letters, structural_facts};
use kryptos_k4::quagmire_search::{QuagmireKind, SearchSign, search_quagmire};

fn main() {
    let f = structural_facts(96);
    println!("structural_facts(96).periodic_substitution_impossible_periods = {:?}", f.periodic_substitution_impossible_periods);
    println!("structural_facts(96).quagmire_i_any_alphabet_impossible_periods = {:?}", f.quagmire_i_any_alphabet_impossible_periods);
    println!("structural_facts(96).quagmire_ii_any_alphabet_impossible_periods = {:?}", f.quagmire_ii_any_alphabet_impossible_periods);
    let anchors = anchor_letters();
    for (name, kind) in [("I", QuagmireKind::I), ("II", QuagmireKind::II)] {
        for (sname, sign) in [("vig", SearchSign::VigenereOrVariant), ("beau", SearchSign::Beaufort)] {
            let mut imp = Vec::new();
            let mut und = Vec::new();
            for period in 1..=96 {
                let (r, _) = search_quagmire(&anchors, kind, sign, period, 200_000_000);
                match format!("{r:?}").as_str() {
                    "Impossible" => imp.push(period),
                    "Undecided" => und.push(period),
                    _ => {}
                }
            }
            println!("search_quagmire {name} {sname}: impossible={imp:?} undecided={und:?}");
        }
    }
    let mut out = Vec::new();
    for period in [27usize, 28, 29, 30, 41] {
        let (r, n) = search_quagmire(&anchors, QuagmireKind::III, SearchSign::VigenereOrVariant, period, 2_000_000_000);
        out.push(format!("{period}:{r:?}({n} nodes)"));
    }
    println!("search_quagmire III vig at periods the self-encryption rule leaves open: {}", out.join(", "));
}
