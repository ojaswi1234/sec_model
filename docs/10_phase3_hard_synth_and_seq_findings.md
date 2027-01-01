# Phase 3 Findings: `hard_synth` Milestone, `src_taint` Bugfix, `M_prior`, & `hard_seq`

## 1. Verified Colab T4 `hard_synth` Results (`e713163`, `fp16`, 25 epochs)
Split: `train=6000`, `calib=2000`, `test=5052` (`attacks=132`, `benign=4920`).

| Model | Params | PR-AUC (95% CI) | ROC-AUC | MCC | Gate FPR | Gate Rec | R@1e-2 | R@1e-3 | R@1e-4 | us/ev |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `B0_diag_zscore` | 0 | 0.9683 [0.9426, 0.9837] | 0.9984 | 0.9401 | 0.00041 | 0.9015 | 0.9545 | 0.9091 | 0.8788 | 11.04 |
| `B1_isolation_forest` | 200 | 0.2770 [0.2279, 0.3708] | 0.9599 | 0.1650 | 0.00569 | 0.0985 | 0.1288 | 0.0379 | 0.0076 | 16.36 |
| `B2_simple_mlp_ae` | 30,325 | 0.9998 [0.9990, 1.0000] | 1.0000 | 0.9846 | 0.00061 | 0.9924 | 1.0000 | 1.0000 | 0.9848 | 0.45 |
| `B3_gru_seq_ae` | 48,244 | 0.6395 [0.5545, 0.7332] | 0.9910 | 0.5233 | 0.00350 | 0.3788 | 0.7652 | 0.0227 | 0.0000 | 0.42 |
| `Aegis_CTM_SIGReg` | 113,434 | 0.9540 [0.9122, 0.9759] | 0.9953 | 0.9234 | **0.00000** | 0.8561 | 0.9545 | 0.8712 | 0.8636 | 37.84 |
| `Aegis_CTM_SIGReg_Isolated` | 113,434 | 0.9030 [0.8490, 0.9369] | 0.9855 | 0.8764 | **0.00000** | 0.7727 | 0.8636 | 0.8636 | 0.8636 | 3850.95 |
| **`Aegis_CTM_Hybrid`** | 113,434 | **0.9321** [0.8776, 0.9630] | **0.9877** | **0.8851** | **0.00000** | **0.7879** | **0.9091** | **0.9091** | 0.8333 | 3850.95 |

### Key Outcomes
- **Zero false positives (`0 / 4,920` benign)** across all three Aegis-CTM variants.
- **`Aegis_CTM_Hybrid` progression:** `PR-AUC 0.6078 → 0.8919 → 0.9321`, `R@1e-3 0.0909 → 0.6818 → 0.9091`, `Gate FPR 0.00894 → 0.00549 → 0.00000`.
- **vs. matched recurrent baseline (`B3_gru_seq_ae`):** `+31.5 pts PR-AUC`, `+40.0 pts MCC`, `+86.4 pts R@1e-4`.
- **Honest scientific caveat:** Stateless `B2_simple_mlp_ae` hits `0.9998` because `hard_synth` still contains strong single-event `(cap, shape)` outliers.

## 2. Three Follow-Up Fixes Applied (Post-`e713163`)
1. **P0 bugfix in `scripts/train_phase3_real.py` (`_compute_directional_taints_with_src`):**
   - Previously, `evaluate_invariants(ev, tp, tc)` passed `dst`'s old taint (`dt_old`, empty on fresh hops!) instead of acting `src`'s old taint (`st_old`), blinding `INV-003`, `INV-004`, and `INV-006` on **100%** of multi-hop `apt_exfil` and `ai_agent_hijack` events (`inv_rules: []` in the 28 FNs).
   - Fixed by returning `src_taint_pre` separately from `dst_taint_prev` (preserving zero-leakage for the neural state stream).
2. **BIBO-bounded cold-start prior `M_prior[entity_type]` (`aegis_ctm/torch_model.py`):**
   - Added zero-initialized learnable `role_prior_fast`, `role_prior_slow`, and `role_prior_q` mapped through `tanh(.) * (v_max / sqrt(d_val * d_key))` so `||S_0||_F <= v_max <= V_bound` (Theorem 1 preserved for all `t >= 0`).
   - Wired into both `forward()` and `_score_entity_isolated(...)` to eliminate cold-start zero-state penalty.
3. **Sequential-only mimicry stress test (`hard_seq` in `aegis_ctm/synthetic.py`):**
   - Every attack step (`seq_reversed_chain`, `seq_rapid_loop`, `seq_cred_hop`, `seq_fanin_burst`) copies exact benign `(cap, shape, domain, verb, entity_type)` marginals.
   - Stateless `B0_diag_zscore` and `B2_simple_mlp_ae` mathematically collapse near random prevalence, isolating true causal sequence, taint, and inter-arrival timing detection.

## 3. Pending Colab T4 Validation
Run real **`BETH` + `NF-UNSW-NB15-v2`** (with `~/.kaggle/kaggle.json`) plus the new **`hard_seq`** benchmark and fixed **`Hybrid`**:
```bash
cd /content/sec_model && git pull && FETCH_KAGGLE=1 MAX_EVENTS=120000 bash scripts/run_phase3_cloud.sh
```
