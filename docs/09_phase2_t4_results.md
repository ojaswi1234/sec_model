# 09 — Phase 2 Colab T4 GPU Results & Ablation Log

Exact empirical results from Google Colab (**T4 GPU**, `amp=fp16`, `CUDA=True`) across `v0.4` → `v0.4.1` → `v0.4.2`, including the diagnostic discovery that resolved both JEPA energy inversion and provenance `READ` taint explosion.

---

## 1. Iteration History (`v0.4` → `v0.4.2`)

1. **`v0.4` (CPU diagnostic run, pre-fix):**
   - `A1_stateless_no_cap`: `erank=0.0156`, `PR-AUC=1.0000` (exposed trivially separable synthetic marginals!).
   - `A4a_jepa_vicreg`: `erank=0.1549`, `PR-AUC=0.1883`, `Gate Recall=0.1364` (inverted energy from unnormalized MSE + missing `verb` conditioning).
   - `A4b_jepa_sigreg_full`: `erank=0.0280`, `PR-AUC=0.3668`, `Gate Recall=0.6545` (2× PR-AUC & 4.8× recall vs VICReg, but weak `sigreg_weight=0.5` allowed partial collapse).
2. **`v0.4.1` (`055f2cb`, cosine JEPA + `LayerNorm` + `sigreg_weight=5.0` + `hard_mode=True`):**
   - Fixed JEPA collapse & inverted energy (`PR-AUC=0.9755`, `R@1e-4=0.7763`, `base` `ROC-AUC=0.992`).
   - Exposed **provenance `READ` taint explosion**: `READ` chaff from compromised entities to shared files `2000..2049` tainted ~56% of later benign test events, driving `base` **`Trimmed Gate FPR = 55.77%` (`MCC = 0.1293`)** and inflating `QoA_nodes` to `14.8`.
3. **`v0.4.2` (`db942b7`, directional `READ` taint isolation + diagnostics):**
   - Removed `READ`, `ACCESS_CRED`, and `BULK_QUERY` from push propagation (`src → dst`), keeping pull acquisition (`dst → src`) strictly in `_SRC_ACQUIRE_BITS`.
   - Dropped `base` `Trimmed Gate FPR` **75×** (`55.77%` → **`0.74%`**) and lifted `MCC` **`6.7×`** (`0.1293` → **`0.8628`**)!

---

## 2. Final Phase 2 Ablation Ladder (`v0.4.2`, Colab T4 GPU)

Settings: `hard_mode=True` (Markov benign workflows + 12% hard admin/CI/backup lookalikes), `epochs=12`, `seq_len=64`, `batch_size=64`, `chaff=20/step`, `calib_poison_eps=0.02`.

- **Zero-Dep Streaming Engine Baseline (no neural):** `PR-AUC=0.3666` | `R@1e-3=0.1318` | `CampaignDet=100.0%` | `QoA_nodes=14.8`

| Variant | Params | `PR-AUC` | `R@1e-2` | `R@1e-3` | **`R@1e-4`** | `Gate FPR` | `Gate Recall` | `Atk/Ben E` | `erank(z/x/y)` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `A1_stateless_no_cap` | 107,290 | `0.6843` | `0.7489` | `0.1735` | `0.0000` | `0.61%` | `68.95%` | `7.09×` | `0.016/0.425/0.478` |
| `A2_delta_cfc_recon` | 107,290 | `0.6874` | `0.7489` | `0.1826` | `0.0000` | `0.63%` | `69.86%` | `7.07×` | `0.256/0.454/0.506` |
| `A3_delta_cfc_taint_recon` | 113,434 | `0.6952` | `0.7534` | `0.1918` | `0.0000` | `0.59%` | `69.86%` | `7.03×` | `0.227/0.445/0.478` |
| `A4a_jepa_vicreg` | 113,434 | `0.9522` | `0.9452` | **`0.9087`** | `0.3196` | `0.49%` | `94.06%` | `5.48×` | `0.401/0.545/0.542` |
| **`A4b_jepa_sigreg_full`** | **113,434** | **`0.9731`** | **`0.9726`** | `0.8767` | **`0.7443`** | **`0.69%`** | **`95.43%`** | **`9.02×`** | `0.191/0.486/0.498` |

---

## 3. Full `base / jepa_sigreg` T4 Run (`amp=fp16`, `epochs=25`, Early Stop @ ep 23)

- **Best epoch:** `17` | **Params:** `113,434` | **Best Val loss:** `0.07543`
- **`PR-AUC`:** **`0.9967`** | **`ROC-AUC`:** **`0.9999`** | **`MCC`:** **`0.8628`**
- **`Trimmed Gate`:** **`FPR = 0.00744` (`0.74%`)** | **`Recall = 1.0000` (`264/264`)**
- **`Recall@FPR`:** `1e-2 = 1.0000` | `1e-3 = 0.9735` | `1e-4 = 0.8674` | `1e-5 = 0.8333`
- **Energy alignment:** `calib_p50=0.0449`, `calib_p99=0.3766` | `test_ben_p50=0.0567`, `test_ben_p99=0.1355` | **`test_atk_p50=0.4319`**
- **Latency:** batch `p50=125.52 ms` | **per-event `p50=30.64 µs`** (~32,600 events/s before vectorizing `forward_sequence`)
- **Per-Campaign Detection (6/6 at 100%):**
  - `agent_burst`: `36/36 (100.0%)`
  - `ai_agent_hijack`: `36/36 (100.0%)`
  - `apt_exfil`: `48/48 (100.0%)`
  - `audit_tamper`: `12/12 (100.0%)`
  - `honeytoken`: `12/12 (100.0%)`
  - `swarm_probe`: `120/120 (100.0%)`

---

## 4. Honest Bilot et al. Reality Check (Why Phase 3 Real Data Is Required)

Running the zero-parameter `B0_diag_zscore` baseline locally on `hard_synth` yielded `PR-AUC=0.9683`, `MCC=0.9401`, `R@1e-4=0.8788`, `Gate FPR=0.04%`. Aegis-CTM already beat `B0` on `PR-AUC` (`0.9967` vs `0.9683`) and `ROC-AUC` (`0.9999` vs `0.9984`), but synthetic benchmarks remain too structured to separate them decisively — motivating **Phase 3 on real `NF-UNSW-NB15-v2`, `BETH`, and multi-attack `OTRF` telemetry**.
