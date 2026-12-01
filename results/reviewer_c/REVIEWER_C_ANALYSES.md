# Analyses for reviewer C (second review round)

## (1) Localization on test files, unmasked MHEN-S, 10 seeds (2763 file evaluations)

| function score | mean AUC (payload+author vs library) |
|---|---|
| s_topk | 0.510 |
| s_sum | 0.409 |
| s_max | 0.407 |
| s_mean_block | 0.382 |
| size | 0.745 |

| statistic | payload+author | library |
|---|---|---|
| median size (instructions) | 66 | 25 |
| share with at least one signature in the vocabulary | 0.644 | 0.713 |
| share receiving top-K evidence | 0.069 | 0.037 |
| mean score per block (s_sum / blocks) | 0.0126 | 0.0496 |
| mean s_sum | 0.266 | 0.352 |

mean functions with a role per audited file: 215.5, of which payload+author: 27.9; functions with non-zero top-K evidence: 9.3

## (2) Evidence shares for different K (mean over seeds of the per-file mean)

| K | payload+author | helper | library |
|---|---|---|---|
| K=1 | 13.8% | 7.5% | 78.7% |
| K=8 | 15.7% | 11.0% | 73.3% |
| all | 12.5% | 5.0% | 82.5% |
K=8 is the exact attribution of the trained model; K=1 assigns the evidence to the function(s) holding the highest scoring signature; "all" uses the sum of the scores of all signatures of a function (s_sum).

## (3) Recovered functions without a symbol at their start address (excluded), 2024 ground truth files

| ISA | files | functions recovered | without symbol | share |
|---|---|---|---|---|
| ARM | 815 | 192172 | 4815 | 2.5% |
| MIPS | 87 | 11212 | 334 | 3.0% |
| PowerPC | 57 | 10761 | 276 | 2.6% |
| x86 | 35 | 8911 | 361 | 4.1% |
| x86-64 | 53 | 10879 | 102 | 0.9% |
| all | 1047 | 233935 | 5888 | 2.5% |

## (4) Library database D (2020 -> 2024)

rebuilt |D| = 2390 (released file: 2390, identical: True)
| role (final ground truth) | functions | matched by D | share matched |
|---|---|---|---|
| library | 186594 | 169936 | 0.9107 |
| payload | 20693 | 1 | 0.0000 |
| helper | 13677 | 0 | 0.0000 |
| author | 28420 | 2 | 0.0001 |

precision vs payload+helper: 0.99999 ; precision vs payload+helper+author: 0.99998 ; recall over all library-role functions: 0.911
author functions matched by D: 2 (2 with < 5 instructions); most frequent names: internal/cpu.getGOAMD64level (1), runtime.return0 (1)

## (5) Cost of the library database (single CPU core, Python)

| step | measured |
|---|---|
| building D from 2020 ground truth (1065 files) | 0.49 s |
| querying D: 4075 files of 2024, 1086023 functions | 0.147 s (36.0 us per file, 0.135 us per function) |
| memory of D (2390 hashes as a Python set of 64-bit ints) | 213 KB (raw 8 bytes per hash: 19 KB) |

## (6) Detection over seeds (mean +- std)

**masks** (results/masks/libsym_results.csv)

| model | n | F1 | PR-AUC |
|---|---|---|---|
| MHEN-S (proposed) | 10 | 0.9950 +- 0.0030 | 0.9994 +- 0.0006 |
| MHEN-S (proposed) + lib-suppress | 10 | 0.9945 +- 0.0027 | 0.9994 +- 0.0005 |
| MHEN-S (proposed) + lib-suppress(symtab) | 10 | 0.9908 +- 0.0062 | 0.9991 +- 0.0005 |
| MHEN-S (proposed) + lib-suppress(symtab+benign) | 10 | 0.9914 +- 0.0064 | 0.9990 +- 0.0008 |

**unfiltered** (results/library_aware/libaware_results_unfiltered.csv)

| model | n | F1 | PR-AUC |
|---|---|---|---|
| Meta-RF (shortcut probe) | 10 | 0.9944 +- 0.0031 | 0.9998 +- 0.0002 |
| LightGBM | 10 | 0.9979 +- 0.0011 | 0.9999 +- 0.0002 |
| LightGBM-monotone | 10 | 0.9974 +- 0.0020 | 0.9999 +- 0.0001 |
| MLP-flat-AT | 10 | 0.9984 +- 0.0008 | 1.0000 +- 0.0000 |
| HGT-AT | 10 | 0.9970 +- 0.0035 | 0.9999 +- 0.0001 |
| MHEN-O (opcode signature) | 10 | 0.9954 +- 0.0023 | 0.9993 +- 0.0010 |
| MHEN-S (proposed) | 10 | 0.9929 +- 0.0052 | 0.9992 +- 0.0003 |

**library aware** (results/library_aware/libaware_results_filtered.csv)

| model | n | F1 | PR-AUC |
|---|---|---|---|
| Meta-RF (shortcut probe) | 10 | 0.9953 +- 0.0021 | 0.9999 +- 0.0001 |
| LightGBM | 10 | 0.9983 +- 0.0011 | 1.0000 +- 0.0000 |
| LightGBM-monotone | 10 | 0.9979 +- 0.0009 | 1.0000 +- 0.0000 |
| MLP-flat-AT | 10 | 0.9983 +- 0.0012 | 1.0000 +- 0.0000 |
| HGT-AT | 10 | 0.9979 +- 0.0009 | 0.9999 +- 0.0002 |
| MHEN-O (opcode signature) | 10 | 0.9954 +- 0.0017 | 0.9995 +- 0.0003 |
| MHEN-S (proposed) | 10 | 0.9937 +- 0.0023 | 0.9987 +- 0.0010 |


## (7) Author functions whose names identify library code (automatic consistency check of Algorithm 1)

payload functions with such names: 20
author functions: 59844; Go runtime/stdlib: 32288 (54.0%) in 8 files; Sun RPC: 1904 (3.2%) in 23 files; libgcc unwinder: 694 (1.2%) in 35 files
roles of the paper: evidence payload+author 15.7%, helper 11.0%, library 73.3%; AUC s_topk 0.510, size 0.745
author library code relabelled as library: evidence payload+author 15.7%, helper 11.0%, library 73.3%; AUC s_topk 0.511, size 0.745

## (8) Leave one ISA out, change in F1@valthr (library aware minus unfiltered): mean +- std over 10 seeds; pooled mean [95% CI] over 50 pairs

| model | ARM | MIPS | PowerPC | x64 | x86 | pooled [95% CI] |
|---|---|---|---|---|---|---|
| HGT-AT | -0.002 +- 0.005 | -0.012 +- 0.018 | -0.001 +- 0.003 | +0.004 +- 0.008 | -0.001 +- 0.029 | -0.002 [-0.007, +0.002] |
| LightGBM | -0.001 +- 0.017 | +0.006 +- 0.009 | +0.021 +- 0.015 | +0.062 +- 0.067 | -0.019 +- 0.028 | +0.014 [+0.001, +0.026] |
| LightGBM-monotone | +0.011 +- 0.157 | +0.004 +- 0.008 | +0.013 +- 0.010 | +0.121 +- 0.030 | +0.022 +- 0.086 | +0.034 [+0.009, +0.060] |
| MHEN-O (opcode signature) | +0.004 +- 0.016 | -0.035 +- 0.091 | +0.061 +- 0.121 | -0.012 +- 0.073 | -0.028 +- 0.061 | -0.002 [-0.026, +0.022] |
| MHEN-S (proposed) | +0.005 +- 0.008 | +0.022 +- 0.106 | +0.023 +- 0.089 | -0.012 +- 0.039 | -0.033 +- 0.090 | +0.001 [-0.021, +0.022] |
| MLP-flat-AT | -0.006 +- 0.016 | -0.003 +- 0.035 | -0.006 +- 0.024 | -0.036 +- 0.092 | -0.008 +- 0.034 | -0.012 [-0.025, +0.002] |
| Meta-RF (shortcut probe) | +0.002 +- 0.004 | +0.002 +- 0.001 | +0.001 +- 0.006 | -0.000 +- 0.005 | -0.003 +- 0.012 | +0.000 [-0.002, +0.002] |
