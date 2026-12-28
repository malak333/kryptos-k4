"""Assemble result.json from cells_k4.json, control.json, null.json, verify_proofs.json, single_run.json."""
import json
k4 = json.load(open("cells_k4.json"))
ctl = json.load(open("control.json"))
null = json.load(open("null.json"))
proofs = json.load(open("verify_proofs.json"))
single = json.load(open("single_run.json"))
cells = {}
for fam, d in k4.items():
    for rd, r in d.items():
        cells[f"{fam}/{rd}"] = dict(verdict=r["verdict"], nodes=r["nodes"], witness=r.get("witness"),
                                    null_verdicts_200=null.get(fam, {}).get(rd))
res = dict(
    id="H10-05",
    preregistration_sha256="d563c1f8faf4d467949621b8176bbc798823dd5b83cbe5db3527b5efa6552a5b",
    families={
        "FS-std-IJ": "four-square, both plaintext squares the standard I/J-merged square, C1 and C2 free (each any 25 of 26 letters)",
        "FS-std-noQ": "four-square, both plaintext squares the standard Q-omitted square, C1 and C2 free",
        "FS-free": "four-square, all four squares free",
        "TS-{V,H}-{nat,rev}-{T,S}": "two-square, both squares free; V = vertical (shared columns), H = horizontal (shared rows); nat = first ciphertext letter from the first plaintext letter's square, rev = from the second's; T = same column/row gives the plaintext unchanged (transparency), S = gives it swapped. nat-T and rev-S are the uniform rectangle rule (bijective); nat-S and rev-T are mixed readings",
    },
    readings={
        "G0/G1": "one global digraph alignment, pairs start at even/odd positions; the one unpaired end letter (0-based 96 or 0) is unconstrained",
        "Rab": "per-run alignment: run 1 segment (0..33/34) parity a, run 2 segment (62/63..96) parity b; gap 34..62 unconstrained; partner of a run-end anchor letter is the adjacent ciphertext letter",
        "Rab'": "as Rab, but a gap-side partner ciphertext letter is free (any letter)",
    },
    necessary_condition={"G0": {"first_positions_distinct": 24, "missing": "FM", "second_positions_distinct": 21, "missing2": "CEVWY"},
                         "G1": {"first_positions_distinct": 21, "missing": "CEVWY", "second_positions_distinct": 24, "missing2": "FM"},
                         "passes": True},
    cells=cells,
    single_run_verdicts=single,
    proofs=proofs,
    control=ctl,
)
json.dump(res, open("result.json", "w"), indent=1)
print("cells", len(cells))
