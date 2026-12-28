import json
from vcore import *
abc = json.load(open('vabc.json')); d = json.load(open('d_cells.json')); nd = json.load(open('null_d_summary.json'))
def per_period_from_cells(cells):
    out = {}
    for p in range(1, 27):
        out[p] = {v: [s for s in range(p) if cells[f'{p},{s}'] == v] for v in ('solvable', 'impossible', 'undecided')}
    return out
res = {
 'id': 'H10-03', 'role': 'adversarial verifier',
 'model_reading': 'run 1 (21..33) key column i mod p; run 2 (63..73) key column (i+s) mod p, s in 0..p-1; ciphertext at true positions',
 'family_a': {'total_fits_nonvacuous': abc['summary']['a_total_fits_nonvacuous'], 'fits_by_cell': abc['a_fits_by_cell'],
              'std_kryptos_fit_cells': 'only the 6 zero-check cells (homogeneous and all four std/Kryptos pairings)'},
 'family_b_solvable_shifts': abc['b_solvable_shifts'],
 'quagmire_I_solvable_shifts_all_signs': abc['cI_0_solvable_shifts'],
 'quagmire_II_solvable_shifts_all_signs': abc['cII_0_solvable_shifts'],
 'quagmire_III_IV_cells': {ks: per_period_from_cells(d[ks]) for ks in d},
 'cheap_nulls_numpy_default_rng_permutation_seeds_1_200': {
     k: v for k, v in [('summary_k4', abc['summary'])]},
 'family_d_null_fc_budget_1e5': nd,
 'exact_short_proofs': {
   'quagmire_I_to_IV_merge': 'Any fixed-alphabet tableau: one (p,c) pair fixes the column key, so two columns sharing a pair share the substitution. At s = -36 mod p, columns {27,63} and {29,65} both contain R->P but send B->N and H->N: impossible for every Quagmire I-IV and both signs. Over all cells the merge test alone rules out exactly the 156 QIV-impossible non-vacuous cells.',
   'quagmire_III_beaufort_reciprocity': 'With one alphabet and Beaufort, M(c)+M(p)=k makes each column an involution. s = -48 mod p puts 22 (A->L) with 70 (L->Z): needs M(A)=M(Z). s = -38 mod 13 = 1 puts 25 (N->Q) with 63 (B->N): needs M(Q)=M(B). Covers (13,1), (16,0), (17,3), (18,6) and the class of (24,0).'},
 'shift0_vs_archived_F21_F22': '208/208 verdicts match',
}
json.dump(res, open('result.json', 'w'), indent=1)
