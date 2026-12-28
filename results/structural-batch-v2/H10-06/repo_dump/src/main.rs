//! Dump the repo's registered alphabets, anchors and Sign::key table so the
//! Python scorer can be checked against the crate's own definitions.
use kryptos_k4::eliminate::{Sign, anchor_letters, registered_alphabets};
use kryptos_k4::data::K4_CIPHERTEXT;

fn main() {
    let alphabets: Vec<String> = registered_alphabets().iter().map(|a| a.symbols()).collect();
    let labels: Vec<String> = registered_alphabets().iter().map(|a| a.label.clone()).collect();
    let anchors: Vec<(usize, char, char)> = anchor_letters()
        .iter()
        .map(|a| (a.position, (b'A' + a.plain) as char, (b'A' + a.cipher) as char))
        .collect();
    let mut sign_table = serde_json::Map::new();
    for (name, sign) in [("vigenere", Sign::Vigenere), ("beaufort", Sign::Beaufort), ("variant-beaufort", Sign::VariantBeaufort)] {
        let t: Vec<Vec<u8>> = (0..26u8).map(|p| (0..26u8).map(|c| sign.key(p, c)).collect()).collect();
        sign_table.insert(name.to_string(), serde_json::to_value(t).unwrap());
    }
    let out = serde_json::json!({
        "ciphertext": K4_CIPHERTEXT,
        "alphabet_labels": labels,
        "alphabets": alphabets,
        "anchors": anchors,
        "sign_key_table_p_c": sign_table,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
