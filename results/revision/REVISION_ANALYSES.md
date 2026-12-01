# Additional analyses of the revised manuscript

## (1) Evidence shares per malware family

| family | file_evaluations | seeds | share_payload_author | share_helper | share_library |
|---|---|---|---|---|---|
| mirai | 2585 | 10 | 0.1666 | 0.1154 | 0.718 |
| other | 115 | 9 | 0.0574 | 0.0561 | 0.8865 |
| gafgyt | 63 | 10 | 0.0 | 0.0 | 1.0 |

## (2) Library database: common names from all ground truth vs 2020 only (evaluation 2020 -> 2024)

| common_names_from | n_common_names | db_size | removed_shared_with_malware | recall_2020_to_2024 | precision_2020_to_2024 | false_matches |
|---|---|---|---|---|---|---|
| all | 422 | 2390 | 12 | 0.9345 | 0.999994 | 1 |
| 2020 | 385 | 2559 | 26 | 0.9255 | 0.999988 | 2 |

## (3) Ranking metrics of the library-aware settings (mean over runs)

| split | setting | runs | mhen_auc | mhen_ap | mhen_hit5 | size_auc | size_ap | size_hit5 | random_auc | random_ap | random_hit5 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| grouped | unfiltered_all_functions | 10 | 0.5017 | 0.4548 | 0.5013 | 0.7463 | 0.4104 | 0.9921 | 0.4979 | 0.1769 | 0.5258 |
| grouped | unfiltered_non_library | 10 | 0.5254 | 0.6934 | 0.9827 | 0.7518 | 0.8006 | 0.9981 | 0.4886 | 0.607 | 0.9739 |
| grouped | filtered_non_library | 10 | 0.5454 | 0.7038 | 0.9723 | 0.7518 | 0.8006 | 0.9981 | 0.4886 | 0.607 | 0.9739 |
| leave_one_isa_out | unfiltered_all_functions | 50 | 0.5197 | 0.453 | 0.4154 | 0.7766 | 0.4896 | 0.9641 | 0.4962 | 0.2258 | 0.5844 |
| leave_one_isa_out | unfiltered_non_library | 50 | 0.5234 | 0.6818 | 0.9702 | 0.6821 | 0.7664 | 0.9971 | 0.51 | 0.5997 | 0.9871 |
| leave_one_isa_out | filtered_non_library | 50 | 0.5398 | 0.7036 | 0.992 | 0.6821 | 0.7664 | 0.9971 | 0.51 | 0.5997 | 0.9871 |

## (4) Paired change in detection with 95% t confidence intervals (10 seeds)

| comparison | model | subset | metric | n_seeds | mean_delta | ci95_low | ci95_high |
|---|---|---|---|---|---|---|---|
| mask vs no mask | mask (a) | All | F1 | 10 | -0.00042 | -0.00317 | 0.00233 |
| mask vs no mask | mask (a) | All | PR-AUC | 10 | 5e-05 | -0.00043 | 0.00054 |
| mask vs no mask | mask (b) | All | F1 | 10 | -0.00416 | -0.00947 | 0.00115 |
| mask vs no mask | mask (b) | All | PR-AUC | 10 | -0.00028 | -0.00064 | 8e-05 |
| mask vs no mask | mask (c) | All | F1 | 10 | -0.00357 | -0.00896 | 0.00182 |
| mask vs no mask | mask (c) | All | PR-AUC | 10 | -0.00036 | -0.00106 | 0.00034 |
| mask vs no mask | mask (a) | Static-only | F1 | 10 | -0.0002 | -0.00292 | 0.00253 |
| mask vs no mask | mask (a) | Static-only | PR-AUC | 10 | 3e-05 | -0.00012 | 0.00018 |
| mask vs no mask | mask (b) | Static-only | F1 | 10 | -0.00342 | -0.00802 | 0.00118 |
| mask vs no mask | mask (b) | Static-only | PR-AUC | 10 | -0.00013 | -0.00033 | 6e-05 |
| mask vs no mask | mask (c) | Static-only | F1 | 10 | -0.00287 | -0.0079 | 0.00215 |
| mask vs no mask | mask (c) | Static-only | PR-AUC | 10 | -0.00023 | -0.00066 | 0.00021 |
| library-aware vs unfiltered | HGT-AT | All | F1 | 10 | 0.00094 | -0.00146 | 0.00334 |
| library-aware vs unfiltered | HGT-AT | All | FPR@valthr | 10 | 0.00038 | -6e-05 | 0.00082 |
| library-aware vs unfiltered | LightGBM | All | F1 | 10 | 0.00038 | -0.00012 | 0.00087 |
| library-aware vs unfiltered | LightGBM | All | FPR@valthr | 10 | 0.00025 | -0.00071 | 0.00121 |
| library-aware vs unfiltered | LightGBM-monotone | All | F1 | 10 | 0.00053 | -0.00097 | 0.00202 |
| library-aware vs unfiltered | LightGBM-monotone | All | FPR@valthr | 10 | -0.00012 | -0.00131 | 0.00107 |
| library-aware vs unfiltered | MHEN-O (opcode signature) | All | F1 | 10 | 5e-05 | -0.0015 | 0.00161 |
| library-aware vs unfiltered | MHEN-O (opcode signature) | All | FPR@valthr | 10 | -0.00055 | -0.00289 | 0.00179 |
| library-aware vs unfiltered | MHEN-S (proposed) | All | F1 | 10 | 0.00078 | -0.00343 | 0.00498 |
| library-aware vs unfiltered | MHEN-S (proposed) | All | FPR@valthr | 10 | -0.00034 | -0.00235 | 0.00168 |
| library-aware vs unfiltered | MLP-flat-AT | All | F1 | 10 | -0.00011 | -0.00078 | 0.00055 |
| library-aware vs unfiltered | MLP-flat-AT | All | FPR@valthr | 10 | 5e-05 | -0.00067 | 0.00077 |
| library-aware vs unfiltered | Meta-RF (shortcut probe) | All | F1 | 10 | 0.00085 | -0.00015 | 0.00185 |
| library-aware vs unfiltered | Meta-RF (shortcut probe) | All | FPR@valthr | 10 | 0.00198 | -0.00186 | 0.00581 |
| library-aware vs unfiltered | HGT-AT | Static-only | F1 | 10 | 0.00096 | -0.0014 | 0.00332 |
| library-aware vs unfiltered | HGT-AT | Static-only | FPR@valthr | 10 | 0.00085 | -0.00075 | 0.00245 |
| library-aware vs unfiltered | LightGBM | Static-only | F1 | 10 | 0.0003 | -9e-05 | 0.0007 |
| library-aware vs unfiltered | LightGBM | Static-only | FPR@valthr | 10 | 0.00146 | -0.00241 | 0.00533 |
| library-aware vs unfiltered | LightGBM-monotone | Static-only | F1 | 10 | 0.0005 | -0.00076 | 0.00176 |
| library-aware vs unfiltered | LightGBM-monotone | Static-only | FPR@valthr | 10 | -0.00152 | -0.00782 | 0.00477 |
| library-aware vs unfiltered | MHEN-O (opcode signature) | Static-only | F1 | 10 | 0.00056 | -0.00115 | 0.00226 |
| library-aware vs unfiltered | MHEN-O (opcode signature) | Static-only | FPR@valthr | 10 | -0.00716 | -0.02485 | 0.01053 |
| library-aware vs unfiltered | MHEN-S (proposed) | Static-only | F1 | 10 | 0.00046 | -0.0027 | 0.00362 |
| library-aware vs unfiltered | MHEN-S (proposed) | Static-only | FPR@valthr | 10 | -0.00223 | -0.01486 | 0.0104 |
| library-aware vs unfiltered | MLP-flat-AT | Static-only | F1 | 10 | 0.00012 | -0.00016 | 0.00041 |
| library-aware vs unfiltered | MLP-flat-AT | Static-only | FPR@valthr | 10 | 2e-05 | -0.00084 | 0.00088 |
| library-aware vs unfiltered | Meta-RF (shortcut probe) | Static-only | F1 | 10 | 0.00076 | -0.00023 | 0.00175 |
| library-aware vs unfiltered | Meta-RF (shortcut probe) | Static-only | FPR@valthr | 10 | 0.00357 | -0.00981 | 0.01696 |

## (5) Holm correction, leave one ISA out, F1@valthr

| scope | model | isa | delta | p | p_holm |
|---|---|---|---|---|---|
| model x ISA (30 tests) | HGT-AT | ARM | -0.0023 | 0.322265625 | 1.0 |
| model x ISA (30 tests) | HGT-AT | MIPS | -0.0118 | 0.083984375 | 1.0 |
| model x ISA (30 tests) | HGT-AT | PowerPC | -0.0007 | 0.76953125 | 1.0 |
| model x ISA (30 tests) | HGT-AT | x64 | 0.0042 | 0.1328125 | 1.0 |
| model x ISA (30 tests) | HGT-AT | x86 | -0.0009 | 0.76953125 | 1.0 |
| model x ISA (30 tests) | LightGBM | ARM | -0.0014 | 0.556640625 | 1.0 |
| model x ISA (30 tests) | LightGBM | MIPS | 0.0058 | 0.048828125 | 1.0 |
| model x ISA (30 tests) | LightGBM | PowerPC | 0.021 | 0.009765625 | 0.2734 |
| model x ISA (30 tests) | LightGBM | x64 | 0.0625 | 0.01953125 | 0.5273 |
| model x ISA (30 tests) | LightGBM | x86 | -0.0193 | 0.048828125 | 1.0 |
| model x ISA (30 tests) | LightGBM-monotone | ARM | 0.0106 | 0.375 | 1.0 |
| model x ISA (30 tests) | LightGBM-monotone | MIPS | 0.0038 | 0.375 | 1.0 |
| model x ISA (30 tests) | LightGBM-monotone | PowerPC | 0.0127 | 0.01953125 | 0.5273 |
| model x ISA (30 tests) | LightGBM-monotone | x64 | 0.121 | 0.001953125 | 0.0586 |
| model x ISA (30 tests) | LightGBM-monotone | x86 | 0.022 | 0.431640625 | 1.0 |
| model x ISA (30 tests) | MHEN-O (opcode signature) | ARM | 0.0043 | 0.6953125 | 1.0 |
| model x ISA (30 tests) | MHEN-O (opcode signature) | MIPS | -0.0351 | 0.431640625 | 1.0 |
| model x ISA (30 tests) | MHEN-O (opcode signature) | PowerPC | 0.0611 | 0.130859375 | 1.0 |
| model x ISA (30 tests) | MHEN-O (opcode signature) | x64 | -0.0124 | 0.845703125 | 1.0 |
| model x ISA (30 tests) | MHEN-O (opcode signature) | x86 | -0.0278 | 0.001953125 | 0.0586 |
| model x ISA (30 tests) | MHEN-S (proposed) | ARM | 0.005 | 0.048828125 | 1.0 |
| model x ISA (30 tests) | MHEN-S (proposed) | MIPS | 0.0217 | 0.431640625 | 1.0 |
| model x ISA (30 tests) | MHEN-S (proposed) | PowerPC | 0.0226 | 1.0 | 1.0 |
| model x ISA (30 tests) | MHEN-S (proposed) | x64 | -0.0123 | 0.375 | 1.0 |
| model x ISA (30 tests) | MHEN-S (proposed) | x86 | -0.0329 | 0.048828125 | 1.0 |
| model x ISA (30 tests) | MLP-flat-AT | ARM | -0.0061 | 0.431640625 | 1.0 |
| model x ISA (30 tests) | MLP-flat-AT | MIPS | -0.0031 | 0.4921875 | 1.0 |
| model x ISA (30 tests) | MLP-flat-AT | PowerPC | -0.0061 | 0.083984375 | 1.0 |
| model x ISA (30 tests) | MLP-flat-AT | x64 | -0.0364 | 0.6953125 | 1.0 |
| model x ISA (30 tests) | MLP-flat-AT | x86 | -0.0075 | 0.556640625 | 1.0 |
| pooled over 5 ISAs (6 tests) | HGT-AT | all | -0.0023 | 0.601 | 1.0 |
| pooled over 5 ISAs (6 tests) | LightGBM | all | 0.0137 | 0.0631 | 0.2524 |
| pooled over 5 ISAs (6 tests) | LightGBM-monotone | all | 0.034 | 0.000191 | 0.0011 |
| pooled over 5 ISAs (6 tests) | MHEN-O (opcode signature) | all | -0.002 | 0.409 | 1.0 |
| pooled over 5 ISAs (6 tests) | MHEN-S (proposed) | all | 0.0008 | 0.813 | 1.0 |
| pooled over 5 ISAs (6 tests) | MLP-flat-AT | all | -0.0118 | 0.0325 | 0.1625 |

## (6) Mean training time per model and run

| run | model | n_seeds | mean_fit_time_s |
|---|---|---|---|
| masks | MHEN-S (proposed) | 10 | 180.5 |
| masks | MHEN-S (proposed) + lib-suppress | 10 | 164.0 |
| masks | MHEN-S (proposed) + lib-suppress(symtab) | 10 | 155.1 |
| masks | MHEN-S (proposed) + lib-suppress(symtab+benign) | 10 | 149.5 |
| unfiltered | Meta-RF (shortcut probe) | 10 | 3.1 |
| unfiltered | LightGBM | 10 | 17.4 |
| unfiltered | LightGBM-monotone | 10 | 178.8 |
| unfiltered | MLP-flat-AT | 10 | 20.9 |
| unfiltered | HGT-AT | 10 | 240.7 |
| unfiltered | MHEN-O (opcode signature) | 10 | 165.6 |
| unfiltered | MHEN-S (proposed) | 10 | 143.7 |
| library-aware | Meta-RF (shortcut probe) | 10 | 3.1 |
| library-aware | LightGBM | 10 | 23.3 |
| library-aware | LightGBM-monotone | 10 | 199.9 |
| library-aware | MLP-flat-AT | 10 | 22.2 |
| library-aware | HGT-AT | 10 | 262.7 |
| library-aware | MHEN-O (opcode signature) | 10 | 156.4 |
| library-aware | MHEN-S (proposed) | 10 | 140.9 |
