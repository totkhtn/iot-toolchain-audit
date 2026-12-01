"""Stratified sample of functions for an independent manual validation of the automatic role labels (Algorithm 1),
and evaluation of the completed annotation.

  sample:   python3 code/23_manual_validation_sample.py sample --n 100 --out out/manual_validation
            -> annotation_sheet.csv (blind: no automatic role), key.csv (automatic roles), per stratum 100 functions
               (payload, author, helper, library), 20 per ISA, one function per randomly drawn file
  evaluate: python3 code/23_manual_validation_sample.py evaluate --sheet1 A1.csv --sheet2 A2.csv --key key.csv
            -> precision and recall of every automatic role against the adjudicated manual label, Cohen's kappa
               between the two annotators
"""
import argparse, csv, os, random, sys
from collections import Counter, defaultdict

ap = argparse.ArgumentParser(); ap.add_argument('mode', choices=['sample', 'evaluate'])
ap.add_argument('--n', type=int, default=100); ap.add_argument('--seed', type=int, default=2026)
ap.add_argument('--out', default='out/manual_validation'); ap.add_argument('--w', default='workdir')
ap.add_argument('--sheet1'); ap.add_argument('--sheet2'); ap.add_argument('--key')
a = ap.parse_args()
ROLES = ['payload', 'author', 'helper', 'library']
ARCH = {'EM_ARM': 'ARM', 'EM_MIPS': 'MIPS', 'EM_PPC': 'PowerPC', 'EM_386': 'x86', 'EM_X86_64': 'x86-64'}

if a.mode == 'sample':
    files = {r['file_hash']: r for r in csv.DictReader(open(f'{a.w}/gt_v2/gt_files.csv', encoding='utf-8'))}
    strata = defaultdict(list)
    for r in csv.DictReader(open(f'{a.w}/gt_v2/gt_functions.csv', encoding='utf-8')):
        fr = files.get(r['file_hash'])
        if fr and r['role_detail'] in ROLES:
            strata[(r['role_detail'], ARCH.get(fr['arch'], fr['arch']))].append((r, fr))
    rng = random.Random(a.seed); out = []
    for ro in ROLES:
        isas = sorted({k[1] for k in strata if k[0] == ro}); per = a.n // len(isas); left = a.n
        # equal share per ISA (ISAs with fewer functions give their remainder to the others)
        avail = {i: len(strata[(ro, i)]) for i in isas}; take = {i: min(per, avail[i]) for i in isas}
        rest = a.n - sum(take.values())
        for i in sorted(isas, key=lambda i: -avail[i]):
            add = min(rest, avail[i] - take[i]); take[i] += add; rest -= add
        for i in isas:
            # file-weighted: one function from each of take[i] random files (as the audit averages over files);
            # if there are fewer files than needed, further functions are drawn from the same files
            byf = defaultdict(list)
            for r, fr in strata[(ro, i)]: byf[r['file_hash']].append((r, fr))
            pools = {h: rng.sample(v, len(v)) for h, v in byf.items()}; got = 0
            while got < take[i]:
                hs = [h for h in pools if pools[h]]; rng.shuffle(hs)
                for h in hs[:take[i] - got]:
                    out.append((ro, i) + pools[h].pop()); got += 1
    rng.shuffle(out); os.makedirs(a.out, exist_ok=True)
    with open(f'{a.out}/annotation_sheet.csv', 'w', newline='', encoding='utf-8') as f, \
         open(f'{a.out}/key.csv', 'w', newline='', encoding='utf-8') as g:
        w = csv.writer(f); k = csv.writer(g)
        w.writerow(['id', 'file_sha256', 'period', 'isa', 'family', 'address_hex', 'size_bytes', 'symbol_name',
                    'manual_role', 'unsure', 'comment'])
        k.writerow(['id', 'auto_role', 'isa', 'period'])
        for j, (ro, i, r, fr) in enumerate(out, 1):
            w.writerow([j, r['file_hash'], fr['period'], i, fr['family'], hex(int(r['addr'])), r['size'], r['name'], '', '', ''])
            k.writerow([j, ro, i, fr['period']])
    c = Counter((ro, i) for ro, i, _, _ in out)
    print('sample of %d functions written to %s' % (len(out), a.out))
    for ro in ROLES: print(ro, {i: c[(ro, i)] for i in sorted({x[1] for x in c if x[0] == ro})})
    sys.exit()

# ------------------------------------------------------------------ evaluate
def load(p):
    return {r['id']: r['manual_role'].strip().lower() for r in csv.DictReader(open(p, encoding='utf-8-sig'))}
A1, A2 = load(a.sheet1), load(a.sheet2); key = {r['id']: r['auto_role'] for r in csv.DictReader(open(a.key, encoding='utf-8'))}
ids = [i for i in key if A1.get(i) in ROLES and A2.get(i) in ROLES]
po = sum(A1[i] == A2[i] for i in ids) / len(ids)
c1, c2 = Counter(A1[i] for i in ids), Counter(A2[i] for i in ids)
pe = sum(c1[r] * c2[r] for r in ROLES) / len(ids) ** 2
print('functions annotated by both: %d; raw agreement %.3f; Cohen kappa %.3f' % (len(ids), po, (po - pe) / (1 - pe)))
agreed = [i for i in ids if A1[i] == A2[i]]
print('evaluation on the %d functions where both annotators agree (disagreements are adjudicated separately)' % len(agreed))
for r in ROLES:
    tp = sum(1 for i in agreed if key[i] == r and A1[i] == r)
    p = tp / max(1, sum(1 for i in agreed if key[i] == r)); rc = tp / max(1, sum(1 for i in agreed if A1[i] == r))
    print('%-8s precision %.3f  recall %.3f' % (r, p, rc))
# coarse roles used in the paper: positives (payload+author) vs library
co = lambda r: 'pos' if r in ('payload', 'author') else r
for r in ('pos', 'library'):
    tp = sum(1 for i in agreed if co(key[i]) == r and co(A1[i]) == r)
    print('%-8s precision %.3f' % (r, tp / max(1, sum(1 for i in agreed if co(key[i]) == r))))
