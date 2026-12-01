"""Additional analyses requested in the second review round (reviewer C), computed from the released data only
(no binaries, no feature files, no retraining).

  (1) localization: why the top-K attribution ranks payload functions poorly; alternative function scores
  (2) sensitivity of the evidence shares to K (K = 1, 8, all signatures), from the function-level caches
  (3) share of recovered functions without a symbol (excluded from evaluation), per ISA
  (4) scope of the precision of the library database: precision against payload+helper and against
      payload+helper+author functions; author functions matched by the database
  (5) measured cost of building and querying the library database
  (6) mean and standard deviation over seeds of the detection results (input of the tables)

Usage (repository root, after scripts/setup_workdir.py):  python3 code/22_reviewer_c_analyses.py --out out/reviewer_c
"""
import argparse, csv, glob, gzip, os, random, re, statistics as st, sys, time, tracemalloc
from collections import Counter, defaultdict

ap = argparse.ArgumentParser(); ap.add_argument('--out', default='out/reviewer_c'); ap.add_argument('--w', default='workdir')
a = ap.parse_args(); W = a.w; os.makedirs(a.out, exist_ok=True)
SEEDS = [10, 42, 100, 314, 555, 777, 999, 1234, 2024, 2026]
ARCH = {'EM_ARM': 'ARM', 'EM_MIPS': 'MIPS', 'EM_PPC': 'PowerPC', 'EM_386': 'x86', 'EM_X86_64': 'x86-64'}
md = []
def P(*x):
    s = ' '.join(str(v) for v in x); print(s); md.append(s)

# ---------------------------------------------------------------- ground truth (final roles, gt_v2)
EXTRA = re.compile(r'flood|attack|scanner|killer|watchdog|vse|deobf|random_string|^astd$|^add_strings$|'
                   r'^add_entry$|^rand_alpha_str$|^rand_int$|^rand_next_range$|^getRandom|^makeRandom|huawei|'
                   r'exploit|botkill|^csum$|^trim$|^itoa$|cnc|^do_clone$', re.I)   # EXTRA_MALWARE_NAMES of code/02
role = defaultdict(dict); rdet = defaultdict(dict); fname = defaultdict(dict)
with open(f'{W}/gt_v2/gt_functions.csv', encoding='utf-8') as f:
    for r in csv.DictReader(f):
        a_ = int(r['addr']); ro, rd = r['role'], r['role_detail']
        if ro == 'other' and EXTRA.search(r['name']): ro, rd = 'payload', 'payload'
        role[r['file_hash']][a_] = ro; rdet[r['file_hash']][a_] = rd
        fname[r['file_hash']][a_] = r['name']
gtf = {r['file_hash']: r for r in csv.DictReader(open(f'{W}/gt_v2/gt_files.csv', encoding='utf-8'))}

def auc(pos, neg):
    if not pos or not neg: return None
    allv = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg]); i = 0; sp = 0.0
    while i < len(allv):
        j = i
        while j < len(allv) and allv[j][0] == allv[i][0]: j += 1
        sp += (i + j + 1) / 2.0 * sum(t[1] for t in allv[i:j]); i = j
    n1, n0 = len(pos), len(neg)
    return (sp - n1 * (n1 + 1) / 2) / (n1 * n0)

def read_cache(d, t):
    F = defaultdict(dict); arch = {}
    for p in glob.glob(f'{d}/cache_files_*.csv'):
        for r in csv.DictReader(open(p, encoding='utf-8')): arch[r['file_hash']] = r['arch']
    for p in glob.glob(f'{d}/cache_functions_*.csv'):
        for r in csv.DictReader(open(p, encoding='utf-8')):
            if r['file_hash'] in arch:
                F[r['file_hash']][int(r['addr'])] = (int(r['n_blocks']), int(r['ninsn']), float(r['s_sum_' + t]),
                                                    float(r['s_max_' + t]), float(r['s_topk_' + t]), int(r['nk_' + t]))
    return F, arch

# ---------------------------------------------------------------- (1)+(2) localization and K sensitivity, unmasked MHEN-S
SC = ['s_topk', 's_sum', 's_max', 's_mean_block', 'size']
aucs = defaultdict(lambda: defaultdict(list)); shares = {k: defaultdict(lambda: defaultdict(list)) for k in ('K=1', 'K=8', 'all')}
NEV = 0
def sm(d):   # mean over seeds of the per-seed mean (as in code/20_rq1_grouped.py)
    return st.mean(st.mean(v) for v in d.values() if v)
stats = defaultdict(list); rng = random.Random(0)
for s in SEEDS:
    F, arch = read_cache(f'{W}/A_cache_libsym_grouped-2024_seed{s}', 'S')
    test = {l.strip() for l in open(f'{W}/splits/test_hashes_grouped-2024_seed{s}.txt') if l.strip()}
    for h, fun in F.items():
        if h not in test or h not in role: continue
        ad = [x for x in fun if x in role[h]]
        if not any(role[h][x] == 'payload' for x in ad): continue
        ro = [role[h][x] for x in ad]; v = [fun[x] for x in ad]
        col = {'s_topk': [x[4] for x in v], 's_sum': [x[2] for x in v], 's_max': [x[3] for x in v],
               's_mean_block': [x[2] / max(1, x[0]) for x in v], 'size': [x[1] for x in v]}
        pi = [j for j, r_ in enumerate(ro) if r_ == 'payload']; ni = [j for j, r_ in enumerate(ro) if r_ == 'other']
        for k in SC:
            val = auc([col[k][j] for j in pi], [col[k][j] for j in ni])
            if val is not None: aucs[k][s].append(val)
        # evidence shares for K = 8 (exact), all signatures (s_sum), K = 1 (function(s) holding the top signature)
        mx = max(col['s_max']) if col['s_max'] else 0
        holder = [1.0 if (mx > 0 and abs(x - mx) <= 1e-9 * max(1, mx)) else 0.0 for x in col['s_max']]
        for name, c in (('K=8', col['s_topk']), ('all', col['s_sum']), ('K=1', holder)):
            tot = sum(c)
            if tot > 0:
                for r_ in ('payload', 'helper', 'other'):
                    shares[name][r_][s].append(sum(x for x, y in zip(c, ro) if y == r_) / tot)
        # descriptive statistics of positives vs library functions
        for j in pi:
            stats['pos_ninsn'].append(v[j][1]); stats['pos_in_vocab'].append(v[j][5] > 0); stats['pos_topk>0'].append(v[j][4] > 0)
            stats['pos_mean_block'].append(col['s_mean_block'][j]); stats['pos_ssum'].append(col['s_sum'][j])
        for j in ni:
            stats['lib_ninsn'].append(v[j][1]); stats['lib_in_vocab'].append(v[j][5] > 0); stats['lib_topk>0'].append(v[j][4] > 0)
            stats['lib_mean_block'].append(col['s_mean_block'][j]); stats['lib_ssum'].append(col['s_sum'][j])
        stats['n_func'].append(len(ad)); stats['n_pos'].append(len(pi)); stats['n_topk'].append(sum(1 for x in col['s_topk'] if x > 0))

P('# Analyses for reviewer C (second review round)\n')
P('## (1) Localization on test files, unmasked MHEN-S, 10 seeds (%d file evaluations)\n' % sum(len(v) for v in aucs['s_topk'].values()))
P('| function score | mean AUC (payload+author vs library) |'); P('|---|---|')
for k in SC: P('| %s | %.3f |' % (k, sm(aucs[k])))
P('\n| statistic | payload+author | library |'); P('|---|---|---|')
P('| median size (instructions) | %d | %d |' % (st.median(stats['pos_ninsn']), st.median(stats['lib_ninsn'])))
P('| share with at least one signature in the vocabulary | %.3f | %.3f |' % (st.mean(stats['pos_in_vocab']), st.mean(stats['lib_in_vocab'])))
P('| share receiving top-K evidence | %.3f | %.3f |' % (st.mean(stats['pos_topk>0']), st.mean(stats['lib_topk>0'])))
P('| mean score per block (s_sum / blocks) | %.4f | %.4f |' % (st.mean(stats['pos_mean_block']), st.mean(stats['lib_mean_block'])))
P('| mean s_sum | %.3f | %.3f |' % (st.mean(stats['pos_ssum']), st.mean(stats['lib_ssum'])))
P('\nmean functions with a role per audited file: %.1f, of which payload+author: %.1f; functions with non-zero top-K evidence: %.1f' % (st.mean(stats['n_func']), st.mean(stats['n_pos']), st.mean(stats['n_topk'])))
P('\n## (2) Evidence shares for different K (mean over seeds of the per-file mean)\n')
P('| K | payload+author | helper | library |'); P('|---|---|---|---|')
for k in ('K=1', 'K=8', 'all'):
    P('| %s | %.1f%% | %.1f%% | %.1f%% |' % (k, 100 * sm(shares[k]['payload']), 100 * sm(shares[k]['helper']), 100 * sm(shares[k]['other'])))
P('K=8 is the exact attribution of the trained model; K=1 assigns the evidence to the function(s) holding the highest scoring signature; '
  '"all" uses the sum of the scores of all signatures of a function (s_sum).')

# ---------------------------------------------------------------- (3) functions without a symbol, per ISA (all ground truth files)
F, arch = read_cache(f'{W}/A_cache_libsym_grouped-2024_seed42', 'S')
cnt = defaultdict(lambda: [0, 0, 0])
for h, fun in F.items():
    if h not in role: continue
    A_ = ARCH.get(arch[h], arch[h]); m = sum(1 for x in fun if x in role[h])
    cnt[A_][0] += len(fun); cnt[A_][1] += len(fun) - m; cnt[A_][2] += 1
P('\n## (3) Recovered functions without a symbol at their start address (excluded), 2024 ground truth files\n')
P('| ISA | files | functions recovered | without symbol | share |'); P('|---|---|---|---|---|')
tot = [0, 0, 0]
for A_ in ('ARM', 'MIPS', 'PowerPC', 'x86', 'x86-64'):
    if A_ in cnt:
        c = cnt[A_]; tot = [x + y for x, y in zip(tot, c)]
        P('| %s | %d | %d | %d | %.1f%% |' % (A_, c[2], c[0], c[1], 100 * c[1] / c[0]))
P('| all | %d | %d | %d | %.1f%% |' % (tot[2], tot[0], tot[1], 100 * tot[1] / tot[0]))

# ---------------------------------------------------------------- (4)+(5) library database: precision scope and cost
hf = {}
with gzip.open('data/function_hashes/hashed_files.csv.gz', 'rt') as f:
    for r in csv.DictReader(f): hf[(r['period'], r['file_hash'])] = r['group']
rows = defaultdict(list)
t0 = time.perf_counter()
with gzip.open(f'{W}/function_hashes/function_hashes.csv.gz', 'rt') as f:
    for r in csv.DictReader(f):
        rows[(r['period'], r['file_hash'])].append((int(r['addr']), int(r['ninsn']), r['h_op']))
t_read = time.perf_counter() - t0
Dfile = [l.split('\t')[0] for l in open(f'{W}/libaware/library_functions_2020.txt') if l.strip() and not l.startswith('#')]
D = set(Dfile)
# rebuild D from the 2020 ground truth to time the construction (names: common library names C, as in Algorithm 3)
gt1 = defaultdict(dict)
for r in csv.DictReader(open(f'{W}/gt/gt_functions.csv', encoding='utf-8')): gt1[r['file_hash']][int(r['addr'])] = (r['name'], r['role'])
nf = defaultdict(set)
for h, d in gt1.items():
    for x, (n, ro) in d.items():
        if ro == 'other' and not EXTRA.search(n): nf[n].add(h)
C = {n for n, s_ in nf.items() if len(s_) / len(gt1) >= 0.10 and n != 'main'}
t0 = time.perf_counter(); lib, mal = set(), set()
for (per, h), fs in rows.items():
    if per != '2020' or hf.get((per, h)) != 'gt': continue
    for x, ni, hh in fs:
        if x not in gt1.get(h, {}): continue
        n, ro = gt1[h][x]
        if ro == 'other' and EXTRA.search(n): ro = 'payload'
        if ro in ('payload', 'helper'): mal.add(hh)
        elif n in C: lib.add(hh)
D2 = lib - mal; t_build = time.perf_counter() - t0
P('\n## (4) Library database D (2020 -> 2024)\n')
P('rebuilt |D| = %d (released file: %d, identical: %s)' % (len(D2), len(D), D2 == D))
cnt = Counter(); matched_author = Counter(); small_author = 0
for (per, h), fs in rows.items():
    if per != '2024' or hf.get((per, h)) != 'gt': continue
    for x, ni, hh in fs:
        if x not in rdet.get(h, {}): continue
        rd = rdet[h][x]; m = hh in D
        cnt[(rd, m)] += 1
        if rd == 'author' and m:
            matched_author[fname[h][x]] += 1; small_author += ni < 5
P('| role (final ground truth) | functions | matched by D | share matched |'); P('|---|---|---|---|')
for rd in ('library', 'payload', 'helper', 'author'):
    n = cnt[(rd, True)] + cnt[(rd, False)]
    P('| %s | %d | %d | %.4f |' % (rd, n, cnt[(rd, True)], cnt[(rd, True)] / n if n else 0))
tp = cnt[('library', True)]
fp_ph = cnt[('payload', True)] + cnt[('helper', True)]; fp_all = fp_ph + cnt[('author', True)]
P('\nprecision vs payload+helper: %.5f ; precision vs payload+helper+author: %.5f ; recall over all library-role functions: %.3f'
  % (tp / (tp + fp_ph), tp / (tp + fp_all), tp / (cnt[('library', True)] + cnt[('library', False)])))
P('author functions matched by D: %d (%d with < 5 instructions); most frequent names: %s'
  % (sum(matched_author.values()), small_author, ', '.join('%s (%d)' % kv for kv in matched_author.most_common(15))))
# cost of querying D
ev = [(k, fs) for k, fs in rows.items() if k[0] == '2024']
t0 = time.perf_counter(); nfun = 0
for k, fs in ev:
    for x, ni, hh in fs: nfun += 1; _ = hh in D
t_q = time.perf_counter() - t0
tracemalloc.start(); Dm = set(int(x, 16) for x in Dfile); mem = tracemalloc.get_traced_memory()[1]; tracemalloc.stop()
P('\n## (5) Cost of the library database (single CPU core, Python)\n')
P('| step | measured |'); P('|---|---|')
P('| building D from 2020 ground truth (%d files) | %.2f s |' % (sum(1 for k in rows if k[0] == '2020' and hf.get(k) == 'gt'), t_build))
P('| querying D: %d files of 2024, %d functions | %.3f s (%.1f us per file, %.3f us per function) |' % (len(ev), nfun, t_q, 1e6 * t_q / len(ev), 1e6 * t_q / nfun))
P('| memory of D (%d hashes as a Python set of 64-bit ints) | %.0f KB (raw 8 bytes per hash: %.0f KB) |' % (len(D), mem / 1024, len(D) * 8 / 1024))

# ---------------------------------------------------------------- (6) detection: mean +- std over seeds
P('\n## (6) Detection over seeds (mean +- std)\n')
for name, p in (('masks', 'results/masks/libsym_results.csv'), ('unfiltered', 'results/library_aware/libaware_results_unfiltered.csv'),
                ('library aware', 'results/library_aware/libaware_results_filtered.csv')):
    R = list(csv.DictReader(open(p, encoding='utf-8')))
    keys = [k for k in R[0] if k.lower() in ('model', 'variant', 'name')]
    mk = keys[0] if keys else list(R[0])[0]
    R = [r for r in R if r.get('Subset', 'All') == 'All']
    fcol = ['F1']; pcol = ['PR-AUC']
    g = defaultdict(lambda: ([], []))
    for r in R:
        try:
            g[r[mk]][0].append(float(r[fcol[0]]))
            if pcol: g[r[mk]][1].append(float(r[pcol[0]]))
        except (ValueError, IndexError, KeyError): pass
    P('**%s** (%s)\n' % (name, p)); P('| model | n | F1 | PR-AUC |'); P('|---|---|---|---|')
    for m, (f1, pr) in g.items():
        P('| %s | %d | %.4f +- %.4f | %s |' % (m, len(f1), st.mean(f1), st.stdev(f1) if len(f1) > 1 else 0,
                                           ('%.4f +- %.4f' % (st.mean(pr), st.stdev(pr))) if len(pr) > 1 else '-'))
    P('')

# ---------------------------------------------------------------- (7) sensitivity of RQ1 to author functions that are library code
GO = re.compile(r'^(type:|go:|go\.|runtime\.|internal/|vendor/|crypto/|net/|net\.|os\.|os/|sync\.|sync/|reflect\.|fmt\.|strings\.|'
                r'strconv\.|bytes\.|bufio\.|io\.|io/|math/|math\.|unicode/|unicode\.|time\.|context\.|errors\.|sort\.|syscall\.|'
                r'encoding/|compress/|hash/|path\.|path/|regexp\.|regexp/|log\.|mime\.|mime/|container/|text/|html/|golang\.org/|github\.com/)')
GCC = re.compile(r'^(execute_stack_op|uw_|linear_search_fdes|get_cie_encoding|search_object|init_object|frame_|classify_object|fde_|'
                 r'_Unwind|__gcc_|__register_frame|read_encoded|base_from|size_of_encoded|extract_cie|add_fdes|start_fde|__deregister)')
RPC = re.compile(r'^(xdr|authnone_|authunix_|clnt|svc|pmap_|xdrmem_|xdrrec_|_seterr_reply|_rpc|rpc_|callrpc|bindresvport|get_myaddress)')
def libname(n): return 'Go runtime/stdlib' if GO.search(n) else 'libgcc unwinder' if GCC.search(n) else 'Sun RPC' if RPC.search(n) else None
cat = Counter(); catf = defaultdict(set); nauth = 0
for h, d in rdet.items():
    for x, rd in d.items():
        if rd == 'author':
            nauth += 1; c = libname(fname[h][x])
            if c: cat[c] += 1; catf[c].add(h)
P('\n## (7) Author functions whose names identify library code (automatic consistency check of Algorithm 1)\n')
npg = sum(1 for h, d in rdet.items() for x, rd in d.items() if rd == 'payload' and libname(fname[h][x]))
P('payload functions with such names: %d' % npg)
P('author functions: %d; %s' % (nauth, '; '.join('%s: %d (%.1f%%) in %d files' % (c, v, 100 * v / nauth, len(catf[c])) for c, v in cat.most_common())))
role2 = {h: {x: ('other' if (role[h][x] == 'payload' and libname(fname[h][x])) else role[h][x]) for x in d}
         for h, d in role.items()}
for lab, RO in (('roles of the paper', role), ('author library code relabelled as library', role2)):
    au = defaultdict(lambda: defaultdict(list)); sh = defaultdict(lambda: defaultdict(list))
    for s in SEEDS:
        F, arch = read_cache(f'{W}/A_cache_libsym_grouped-2024_seed{s}', 'S')
        test = {l.strip() for l in open(f'{W}/splits/test_hashes_grouped-2024_seed{s}.txt') if l.strip()}
        for h, fun in F.items():
            if h not in test or h not in RO: continue
            ad = [x for x in fun if x in RO[h]]
            if not any(RO[h][x] == 'payload' for x in ad): continue
            ro = [RO[h][x] for x in ad]; tk = [fun[x][4] for x in ad]; sz = [fun[x][1] for x in ad]
            pi = [j for j, r_ in enumerate(ro) if r_ == 'payload']; ni = [j for j, r_ in enumerate(ro) if r_ == 'other']
            for k, c in (('s_topk', tk), ('size', sz)):
                v = auc([c[j] for j in pi], [c[j] for j in ni])
                if v is not None: au[k][s].append(v)
            if sum(tk) > 0:
                for r_ in ('payload', 'helper', 'other'): sh[r_][s].append(sum(t for t, y in zip(tk, ro) if y == r_) / sum(tk))
    P('%s: evidence payload+author %.1f%%, helper %.1f%%, library %.1f%%; AUC s_topk %.3f, size %.3f' % (
        lab, 100 * sm(sh['payload']), 100 * sm(sh['helper']), 100 * sm(sh['other']), sm(au['s_topk']), sm(au['size'])))

# ---------------------------------------------------------------- (8) leave one ISA out: std per cell and CI of the pooled change
import importlib.util, math
import numpy as np
spec = importlib.util.spec_from_file_location('agg', 'code/17_aggregate_xisa.py'); agg = importlib.util.module_from_spec(spec)
_argv = sys.argv; sys.argv = ['x']; spec.loader.exec_module(agg); sys.argv = _argv
TT = {9: 2.262157, 49: 2.009575}
dd = defaultdict(list)
for fp_ in glob.glob('results/cross_isa/predictions/unfiltered/*.npz'):
    b = os.path.basename(fp_); isa = b.split('ISA-')[1].split('_seed')[0]
    zu = np.load(fp_); zf = np.load(fp_.replace('/unfiltered/', '/filtered/'))
    for m in [k for k in zu.files if not k.startswith(('thr', 'meta_')) and k not in ('y', 'gidx')]:
        dd[(m, isa)].append(agg.evaluate(zf, m)['F1@valthr'] - agg.evaluate(zu, m)['F1@valthr'])
P('\n## (8) Leave one ISA out, change in F1@valthr (library aware minus unfiltered): mean +- std over 10 seeds; pooled mean [95% CI] over 50 pairs\n')
isas = ['ARM', 'MIPS', 'PowerPC', 'x64', 'x86']
P('| model | ' + ' | '.join(isas) + ' | pooled [95% CI] |'); P('|---' * (len(isas) + 2) + '|')
for m in sorted({k[0] for k in dd}):
    cells = ['%+.3f +- %.3f' % (st.mean(dd[(m, i)]), st.stdev(dd[(m, i)])) for i in isas]
    pool = sum((dd[(m, i)] for i in isas), []); mu = st.mean(pool); h = TT[49] * st.stdev(pool) / math.sqrt(len(pool))
    P('| %s | %s | %+.3f [%+.3f, %+.3f] |' % (m, ' | '.join(cells), mu, mu - h, mu + h))

open(f'{a.out}/REVIEWER_C_ANALYSES.md', 'w', encoding='utf-8').write('\n'.join(md) + '\n')
print('written', a.out)
