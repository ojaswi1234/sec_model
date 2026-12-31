# Aegis-CTM: Causal Test-Time-Memory Joint-Embedding Architecture for Cyber Defense

> **Phase 1 Status:** Research, First-Principles Reasoning, Mathematical Verification & Repository Initialization complete.

**Aegis-CTM** (*Causal Test-Time-Memory Joint-Embedding Predictive Architecture*) is a ground-up, non-LLM, sub-quadratic cybersecurity ML architecture engineered specifically for **Blue Teams, Purple Teams, Ethical Hackers, and Real-Time Defenders** facing modern **AI-driven autonomous cyberattacks**.

---

## Why a New Architecture?

Current cyber-ML falls into four paradigms—each hitting a structural wall against autonomous, polymorphic, machine-speed adversaries:

1. **SecLLMs / Cyber Foundation Models** (e.g., *Primus*, *SecLM*): Too heavy ($O(N^2)$, 8B–70B params) for inline telemetry, destroy exact continuous timing & causal topology by treating logs as prose, hallucinate without FPR guarantees, and expose prompt-injection surfaces in attacker-controlled logs.
2. **Provenance GNNs / PIDS** (e.g., *KAIROS*, *MAGIC*, *FLASH*, *ORTHRUS*): Suffer from unbounded graph bloat, heavy message-passing latency, up to 100% evasion under mimicry attacks (*Goyal et al.*, *PROVNINJA*), environment fragility, and unnecessary complexity (*Bilot et al., USENIX Security* — *"Sometimes Simpler is Better"*).
3. **Pure Linear Sequence / SSM Models** (e.g., *Mamba*, *Mambark*, *LogMamba*, *NIDS-Mamba*): Stream in $O(N)$ time, but **flatten heterogeneous causal graphs into 1D sequences**, mixing unrelated hosts/processes (vulnerable to cross-actor chaff flooding), dropping exact rare entity bindings, and wasting capacity predicting raw high-entropy noise.
4. **Static Classifiers & Autoencoders** (e.g., *DeepLog*, *IsolationForest*, *XGBoost*): Blind to zero-days, broken by the base-rate fallacy, fragile to concept drift, and trivially poisoned if adapted naïvely online.

## The Aegis-CTM Core Insight

Attackers using AI can effortlessly randomize hashes, payloads, scripts, domains, and padding noise. What they **cannot** easily fake without breaking their attack objective are:

1. **Cross-boundary causal influence** (untrusted input $\to$ execution $\to$ privilege/credential access $\to$ persistence/egress),
2. **Multi-scale continuous-time dynamics** (machine-speed agent probe-and-adapt bursts at ms–s scale *and* slow-and-low APT beacons at hours–days scale), and
3. **Predictable latent transitions in abstract capability space** (rather than raw syntax/byte space).

Aegis-CTM unites **five minimal, orthogonal mechanisms** with strict $O(1)$ per-event amortized memory & compute and **explicit ablation kill-criteria** (if a component does not beat its simpler predecessor, it is pruned):

1. **Canonical Capability-Boundary Event Lifting (OCSF-Invariant Tokenizer)** — syntax/hash-invariant typed edge representation + immune to prompt injection.
2. **Entity-Indexed Dual-Timescale Contractive Delta-CfC Memory** — isolated bounded hash table of per-entity fast/slow associative matrices with closed-form continuous-time decay and provable **BIBO stability**.
3. **Monotonic Causal Taint Propagation + Top-$K$ Attribution Ring-Buffer** — un-washable lineage tracking (defeats additive mimicry chaff) + instant 5–20 node attack stories (high QoA, zero graph traversal).
4. **Capability-Space JEPA with SIGReg Collapse Prevention** — predicts future *latent capability state* instead of noisy raw tokens; single-hyperparameter isotropic Gaussian regularization.
5. **Symbolic Invariant Firewall + Trimmed Adaptive Conformal Alert Gate** — hard ATT&CK/D3FEND safety floor, blocks online poisoning of calibration/memory, and enforces finite-sample FPR bounds under $\epsilon$-contamination with 3-way Blue-team deferral (auto-close / enrich / contain).

It natively supports **both Blue Team mode** (real-time streaming detection, low-FPR triage, compact attribution, D3FEND playbooks) and **Purple Team mode** (telemetry blind-spot auditing, counterfactual evasion-margin stress testing, adversary-emulation replay scoring).

---

## Scale Tiers

Configured in [configs/aegis_tiers.json](configs/aegis_tiers.json):

| Tier | Target Hardware | Active Entity Slots | Approx. Params | Runtime RAM (fp32 verified) | Throughput Target |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Micro** | Edge / IoT / Termux ARM64 CPU | 4,096 | ~95K | **5.93 MB** (< 8 MB cap) | 10K–30K events/s |
| **Base** | Enterprise Endpoint / SOC Node | 24,576 | ~3.2M | **46.34 MB** (< 64 MB cap) | 100K+ events/s |
| **Fleet** | Multi-Tenant Cloud / Data Lake | 131,072 | ~38M | **454.72 MB** (< 512 MB cap) | 1M+ events/s (GPU) |

*(Note: fp16/bf16 state quantization halves state RAM further, allowing 2× entity capacity within the same cap.)*

---

## Repository Map

| Path | Purpose |
| :--- | :--- |
| [pyproject.toml](pyproject.toml) | `uv`-managed zero-dependency core project & optional `dev`/`ml` extras |
| [docs/01_literature_survey.md](docs/01_literature_survey.md) | SOTA survey (2022–2026), comparison matrix, prior-art differentiation |
| [docs/02_problem_and_threat_model.md](docs/02_problem_and_threat_model.md) | AI-driven threat landscape, attacker capabilities, SOC requirements |
| [docs/03_architecture_spec.md](docs/03_architecture_spec.md) | Complete Aegis-CTM math spec, stability proofs, honest limitations |
| [docs/04_evaluation_and_ablation_plan.md](docs/04_evaluation_and_ablation_plan.md) | Arp/Bilot-compliant benchmark protocol, A0–A6 ablation ladder, kill-criteria |
| [docs/05_adr_log.md](docs/05_adr_log.md) | Architecture Decision Records (ADR-001 to ADR-008) |
| [docs/06_severity_elastic_and_expanded_capabilities.md](docs/06_severity_elastic_and_expanded_capabilities.md) | **v0.2:** 9-domain blueprint, emergent capabilities & `S0`–`S4` severity-elastic design |
| [configs/aegis_tiers.json](configs/aegis_tiers.json) | Micro / Base / Fleet dimension and memory budgets |
| [aegis_ctm/schema.py](aegis_ctm/schema.py) | Canonical OCSF schema (`Domain`, `SeverityTier`, dual clocks, epistemic confidence) |
| [aegis_ctm/invariants.py](aegis_ctm/invariants.py) | Initial auditable MITRE ATT&CK / D3FEND symbolic invariants |
| [aegis_ctm/severity.py](aegis_ctm/severity.py) | **v0.2:** Severity-Adaptive Elastic Controller (`S0`–`S4`, hysteresis, DoS cap, swarm fan-in) |
| [aegis_ctm/memory.py](aegis_ctm/memory.py) | Two-tier bounded Delta-CfC memory, monotonic taint, elastic top-$K$ QoA ring-buffer |
| [aegis_ctm/conformal.py](aegis_ctm/conformal.py) | Trimmed-quantile adaptive conformal alert gate (poisoning-resistant, 3-way deferral) |
| [aegis_ctm/engine.py](aegis_ctm/engine.py) | Unified streaming `AegisEngine` returning compact `AlertBundle`s |
| [aegis_ctm/synthetic.py](aegis_ctm/synthetic.py) | Chronological 9-domain causal stream & adversarial red-team generator |
| [aegis_ctm/purple.py](aegis_ctm/purple.py) | Purple-team evaluation metrics (Recall@FPR, PR-AUC, MCC, MTTD, QoA) & blind-spot auditor |
| [aegis_ctm/converters.py](aegis_ctm/converters.py) | Real telemetry converters (OCSF JSONL, OTRF/Mordor Sysmon, BETH CSV, NetFlow CSV) + bounded shape extractor |
| [aegis_ctm/torch_model.py](aegis_ctm/torch_model.py) | GPU-ready PyTorch Aegis-CTM (JEPA + SIGReg / VICReg / AE + anticipatory rollout) |
| [scripts/setup_cloud_env.py](scripts/setup_cloud_env.py) | Auto-detects Kaggle/Colab, profiles GPU/VRAM/bf16, discovers & converts attached datasets |
| [scripts/setup_colab_kaggle.sh](scripts/setup_colab_kaggle.sh) | One-command bootstrap shell script for fresh Colab/Kaggle notebooks |
| [scripts/download_datasets.py](scripts/download_datasets.py) | Public dataset downloader & Kaggle/academic catalog (OTRF, BETH, NF-UNSW-NB15, LANL, DARPA TC) |
| [scripts/build_sample_datasets.py](scripts/build_sample_datasets.py) | Builds rich 9-domain JSONL sample splits + adversarial stress suite + `DATA_CARD.md` |
| [scripts/train_aegis_ctm.py](scripts/train_aegis_ctm.py) | Detailed GPU training script (AMP, cosine LR, early stopping, plots, per-campaign report, resume) |
| [scripts/train_ablation_colab.py](scripts/train_ablation_colab.py) | Kaggle / Colab A1–A4 ablation runner |
| [scripts/eval_purple_suite.py](scripts/eval_purple_suite.py) | Standalone Purple-Team / Adversarial robustness sweep (chaff, poisoning, prompt injection, OTRF) |
| [data/samples/DATA_CARD.md](data/samples/DATA_CARD.md) | Sample dataset card covering 9 domains, 11 attack families, stress suite & real OTRF sample |
| [notebooks/aegis_ctm_kaggle_colab.ipynb](notebooks/aegis_ctm_kaggle_colab.ipynb) | Turnkey 8-cell Kaggle / Google Colab Jupyter notebook |
| [scripts/verify_phase1_math.py](scripts/verify_phase1_math.py) | Zero-dependency mathematical verification suite (stability, taint, SIGReg, conformal) |
| [tests/test_severity_elastic.py](tests/test_severity_elastic.py) | Unit tests for severity-elastic & anti-evasion guarantees |
| [tests/test_engine_end_to_end.py](tests/test_engine_end_to_end.py) | End-to-end tests for memory pinning, conformal, QoA, polymorphic & PID-spray |
| [tests/test_converters_and_samples.py](tests/test_converters_and_samples.py) | Tests for converters, shape extractor, curated & real OTRF sample datasets |

---

## Quick Setup with `uv`

```bash
uv sync --extra dev
uv run python scripts/verify_phase1_math.py
uv run pytest
```

## One-Command Kaggle / Google Colab Setup

```bash
!git clone https://github.com/ojaswi1234/sec_model.git && cd sec_model
!FETCH_OTRF=1 bash scripts/setup_colab_kaggle.sh
```

Or open [notebooks/aegis_ctm_kaggle_colab.ipynb](notebooks/aegis_ctm_kaggle_colab.ipynb) directly — it auto-detects GPU/VRAM, converts attached `/kaggle/input` or mounted Drive datasets (BETH, NF-UNSW-NB15, OTRF) to OCSF JSONL, saves `artifacts/env_profile.json`, and prints/runs the auto-tuned training command.
