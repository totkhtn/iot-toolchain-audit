# -*- coding: utf-8 -*-
"""21_revision_analyses.py: additional analyses of the revised manuscript, computed from the released data only.

  (1) Evidence shares per malware family (unmasked MHEN-S, test files, ground truth v2, 10 seeds).
  (2) Sensitivity of RQ2 to the common-name set C: C from all ground-truth files versus C from 2020 only.
  (3) AUC, AP and Hit@5 of the library-aware settings and their baselines (Table RQ3b), grouped split and
      leave one ISA out.
  (4) 95% confidence intervals (t interval over seeds) of the paired change in F1 / PR-AUC / FPR@valthr (RQ3a).
  (5) Holm correction of the leave-one-ISA-out Wilcoxon tests (F1@valthr, per model x ISA and pooled).
  (6) Mean training time per model (FitTime_s of the result tables).

Usage (from the repository root, after scripts/setup_workdir.py):
    python3 code/21_revision_analyses.py --out out/revision
Writes one CSV per analysis and REVISION_ANALYSES.md.
"""
import argparse, csv, glob, gzip, math, os, re, statistics as st
from collections import Counter, defaultdict

W = 'workdir'
T975_9 = 2.262157          # t quantile 0.975 with 9 degrees of freedom (10 seeds)
EXTRA_MALWARE_NAMES = re.compile(r'flood|attack|scanner|killer|watchdog|vse|deobf|random_string|^astd$|^add_strings$|'
                                 r'^add_entry$|^rand_alpha_str$|^rand_int$|^rand_next_range$|^getRandom|^makeRandom|huawei|'
                                 r'exploit|botkill|^csum$|^trim$|^itoa$|cnc|^do_clone$', re.I)


def write_csv(path, rows):
    with open(path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)


def family_shares():
    S = defaultdict(lambda: defaultdict(list)); N = Counter()
    for d in sorted(glob.glob(f'{W}/gt_v2_A/A_libsym_S_grouped-2024_seed*')):
        tt = [r for r in csv.DictReader(open(d + '/A_per_file.csv', encoding='utf-8')) if r['is_test'] == 'True']
        for fam in ('mirai', 'gafgyt', 'other'):
            rr = [r for r in tt if r['family'] == fam]; N[fam] += len(rr)
            for v in ('payload', 'helper', 'other'):
                x = [float(r['ev_share_' + v]) for r in rr if r['ev_share_' + v] not in ('', 'nan')]
                if x:
                    S[fam][v].append(st.mean(x))
    return [dict(family=fam, file_evaluations=N[fam], seeds=len(S[fam]['other']),
                 share_payload_author=round(st.mean(S[fam]['payload']), 4), share_helper=round(st.mean(S[fam]['helper']), 4),
                 share_library=round(st.mean(S[fam]['other']), 4)) for fam in ('mirai', 'other', 'gafgyt')]


def library_db_sensitivity():
    files = {(r['period'], r['file_hash']): r for r in csv.DictReader(open(f'{W}/function_hashes/hashed_files.csv', encoding='utf-8'))}
    period_of = {r['file_hash']: r['period'] for r in csv.DictReader(open(f'{W}/gt/gt_files.csv', encoding='utf-8'))}
    gt = defaultdict(dict); nf = {'all': defaultdict(set), '2020': defaultdict(set)}
    for r in csv.DictReader(open(f'{W}/gt/gt_functions.csv', encoding='utf-8')):
        role = r['role']
        if role == 'other' and EXTRA_MALWARE_NAMES.search(r['name']):
            role = 'payload'
        gt[r['file_hash']][int(r['addr'])] = (r['name'], role)
        if role == 'other':
            nf['all'][r['name']].add(r['file_hash'])
            if period_of[r['file_hash']] == '2020':
                nf['2020'][r['name']].add(r['file_hash'])
    n_all, n20 = len(gt), len({h for h in gt if period_of[h] == '2020'})
    C = {'all': {n for n, s in nf['all'].items() if len(s) / n_all >= 0.10 and n != 'main'},
         '2020': {n for n, s in nf['2020'].items() if len(s) / n20 >= 0.10 and n != 'main'}}
    rows = defaultdict(list)
    with gzip.open(f'{W}/function_hashes/function_hashes.csv.gz', 'rt', encoding='utf-8') as f:
        for r in csv.DictReader(f):
            k = (r['period'], r['file_hash'])
            if k in files and files[k]['group'] == 'gt':
                rows[k].append((int(r['addr']), int(r['ninsn']), r['h_op']))

    def role(h, fa, Cset):
        if fa not in gt.get(h, {}):
            return None
        n, ro = gt[h][fa]
        return 'malware' if ro in ('payload', 'helper') else ('library' if n in Cset else 'other')
    out = []
    for cname in ('all', '2020'):
        lib, mal = Counter(), Counter()
        for k in (k for k in rows if k[0] == '2020'):
            for fa, ni, hh in rows[k]:
                v = role(k[1], fa, C[cname])
                if v == 'library':
                    lib[hh] += 1
                elif v == 'malware':
                    mal[hh] += 1
        D = {hh for hh in lib if hh not in mal}
        tp = fn = fp = 0
        for k in (k for k in rows if k[0] == '2024'):
            for fa, ni, hh in rows[k]:
                v = role(k[1], fa, C['all'])           # evaluation labels as in the paper
                if v == 'library':
                    tp += hh in D; fn += hh not in D
                elif v == 'malware':
                    fp += hh in D
        out.append(dict(common_names_from=cname, n_common_names=len(C[cname]), db_size=len(D),
                        removed_shared_with_malware=len([h for h in lib if h in mal]),
                        recall_2020_to_2024=round(tp / (tp + fn), 4), precision_2020_to_2024=round(tp / (tp + fp), 6),
                        false_matches=fp))
    return out


def rq3b_ranking():
    def run(d):
        rows = {r['score']: r for r in csv.DictReader(open(d + '/A_Q1_summary.csv', encoding='utf-8')) if r['group'].endswith('test_only')}
        return {(s, m): float(rows[s][m]) for s in ('s_topk', 'b_ninsn', 'b_random') for m in ('auc', 'ap', 'hit5')}
    out = []
    for split, pat in (('grouped', f'{W}/A_la_ms/%s_grouped-2024_seed*'), ('leave_one_isa_out', f'{W}/A_xisa/*/%s_grouped-ISA-*_seed*')):
        for setting in ('unfiltered_all_functions', 'unfiltered_non_library', 'filtered_non_library'):
            R = [run(d) for d in sorted(glob.glob(pat % setting))]
            row = dict(split=split, setting=setting, runs=len(R))
            for s, name in (('s_topk', 'mhen'), ('b_ninsn', 'size'), ('b_random', 'random')):
                for m in ('auc', 'ap', 'hit5'):
                    row['%s_%s' % (name, m)] = round(st.mean(r[(s, m)] for r in R), 4)
            out.append(row)
    return out


def delta_ci():
    def load(p):
        return {(r['Model'], r['Subset'], r['Seed']): r for r in csv.DictReader(open(p, encoding='utf-8'))}

    def ci(d):
        m = st.mean(d); h = T975_9 * st.stdev(d) / math.sqrt(len(d)); return round(m, 5), round(m - h, 5), round(m + h, 5)
    out = []
    L, base = load('results/masks/libsym_results.csv'), 'MHEN-S (proposed)'
    for sub in ('All', 'Static-only'):
        for suffix, name in ((' + lib-suppress', 'mask (a)'), (' + lib-suppress(symtab)', 'mask (b)'),
                             (' + lib-suppress(symtab+benign)', 'mask (c)')):
            for met in ('F1', 'PR-AUC'):
                d = [float(L[(base + suffix, sub, s)][met]) - float(L[(base, sub, s)][met])
                     for (m, su, s) in L if m == base and su == sub and (base + suffix, sub, s) in L]
                mu, lo, hi = ci(d)
                out.append(dict(comparison='mask vs no mask', model=name, subset=sub, metric=met, n_seeds=len(d), mean_delta=mu, ci95_low=lo, ci95_high=hi))
    U = load('results/library_aware/libaware_results_unfiltered.csv'); F = load('results/library_aware/libaware_results_filtered.csv')
    for sub in ('All', 'Static-only'):
        for m in sorted({k[0] for k in U}):
            for met in ('F1', 'FPR@valthr'):
                d = [float(F[k][met]) - float(U[k][met]) for k in U if k[0] == m and k[1] == sub and k in F]
                mu, lo, hi = ci(d)
                out.append(dict(comparison='library-aware vs unfiltered', model=m, subset=sub, metric=met, n_seeds=len(d), mean_delta=mu, ci95_low=lo, ci95_high=hi))
    return out


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i]); adj = [0.0] * len(ps); run = 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - rank) * ps[i])); adj[i] = run
    return adj


def xisa_holm():
    rows = [r for r in csv.DictReader(open('results/cross_isa/xisa_per_isa.csv', encoding='utf-8'))
            if r['metric'] == 'F1@valthr' and not r['model'].startswith('Meta')]
    adj = holm([float(r['p']) for r in rows])
    out = [dict(scope='model x ISA (30 tests)', model=r['model'], isa=r['isa'], delta=round(float(r['delta']), 4),
                p=float(r['p']), p_holm=round(a, 4)) for r, a in zip(rows, adj)]
    # pooled tests (50 ISA x seed pairs per model), p values of SUMMARY_xisa.md
    pooled = {}
    txt = open('results/cross_isa/SUMMARY_xisa.md', encoding='utf-8').read()
    block = txt.split('## F1@valthr')[1].split('\n## ')[0]
    for line in block.splitlines():
        m = re.match(r'\| ([^|]+?) \|.*\| ([+-][0-9.]+) \(p=([0-9.e-]+)\) \|$', line)
        if m and not m.group(1).startswith(('Meta', 'Model')):
            pooled[m.group(1)] = (float(m.group(2)), float(m.group(3)))
    names = sorted(pooled); adj = holm([pooled[n][1] for n in names])
    out += [dict(scope='pooled over 5 ISAs (6 tests)', model=n, isa='all', delta=pooled[n][0], p=pooled[n][1], p_holm=round(a, 4))
            for n, a in zip(names, adj)]
    return out


def fit_times():
    out = []
    for run, p in (('masks', 'results/masks/libsym_results.csv'), ('unfiltered', 'results/library_aware/libaware_results_unfiltered.csv'),
                   ('library-aware', 'results/library_aware/libaware_results_filtered.csv')):
        d = defaultdict(list)
        for r in csv.DictReader(open(p, encoding='utf-8')):
            if r['Subset'] == 'All':
                d[r['Model']].append(float(r['FitTime_s']))
        out += [dict(run=run, model=m, n_seeds=len(v), mean_fit_time_s=round(st.mean(v), 1)) for m, v in d.items()]
    return out


def table(rows):
    keys = list(rows[0].keys())
    return ['| ' + ' | '.join(keys) + ' |', '|' + '---|' * len(keys)] + ['| ' + ' | '.join(str(r[k]) for k in keys) + ' |' for r in rows]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--out', default='out/revision'); a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    parts = [('(1) Evidence shares per malware family', 'family_shares', family_shares()),
             ('(2) Library database: common names from all ground truth vs 2020 only (evaluation 2020 -> 2024)', 'library_db_sensitivity', library_db_sensitivity()),
             ('(3) Ranking metrics of the library-aware settings (mean over runs)', 'rq3b_ranking', rq3b_ranking()),
             ('(4) Paired change in detection with 95% t confidence intervals (10 seeds)', 'delta_ci', delta_ci()),
             ('(5) Holm correction, leave one ISA out, F1@valthr', 'xisa_holm', xisa_holm()),
             ('(6) Mean training time per model and run', 'fit_times', fit_times())]
    L = ['# Additional analyses of the revised manuscript', '']
    for title, name, rows in parts:
        write_csv(os.path.join(a.out, name + '.csv'), rows)
        L += ['## ' + title, ''] + table(rows) + ['']
    open(os.path.join(a.out, 'REVISION_ANALYSES.md'), 'w', encoding='utf-8').write('\n'.join(L))
    print('\n'.join(L))


if __name__ == '__main__':
    main()
