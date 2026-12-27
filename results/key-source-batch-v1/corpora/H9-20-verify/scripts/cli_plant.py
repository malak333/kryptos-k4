import json, subprocess, os, sys
V = 'results/key-source-batch-v1/corpora/H9-20-verify'
r = json.load(open(f'{V}/verify-result.json'))
trials = r['control']['trials'][:int(sys.argv[1])]
out = []
for t in trials:
    env = dict(os.environ, PLANT_CT=t['ct'])
    j = json.loads(subprocess.run([f'{V}/target-plant/release/kryptos-k4', 'key-language', '--corpus',
        '<corpus dir>/german-v1.txt', '--format', 'json',
        '--top', '8103', '--uniform-samples', '1000'], env=env, capture_output=True, text=True, check=True).stdout)
    hits = {h['tableau']: h for h in j['top']}
    h = hits[t['label']]
    want = [''.join(t['key_window'][p] for p in range(21, 34)), ''.join(t['key_window'][p] for p in range(63, 74))]
    rank = 1 + sum(1 for x in j['top'] if x['score'] > h['score'])
    out.append(dict(label=t['label'], cli_fragments=h['key_fragments'], want=want, match=h['key_fragments'] == want,
                    cli_score=h['score'], my_score=t['score'], compatible=h['score'] >= j['threshold'], rank=rank))
json.dump(out, open(f'{V}/cli-plant-control.json', 'w'), indent=1)
print('n', len(out), 'fragments match', sum(o['match'] for o in out), 'compatible', sum(o['compatible'] for o in out),
      'max |cli-my|', max(abs(o['cli_score'] - o['my_score']) for o in out), 'ranks', sorted(o['rank'] for o in out)[-5:])
print(sorted(set(o['label'].split()[0]+' '+o['label'].split()[1]+' '+o['label'].split()[-1] for o in out)))
