# 01 — Literature Survey & Prior-Art Differentiation

This document synthesizes the state of the art (2022–2026) across five research pillars relevant to designing a genuinely new, optimal defensive cybersecurity ML architecture. Every design choice in Aegis-CTM is traced back to empirical evidence and documented failure modes in peer-reviewed security and ML venues.

---

## Pillar 1: Cybersecurity Foundation Models / SecLLMs

| System / Family | Key Approach | Primary Strengths | Structural Gaps for Inline Defense |
| :--- | :--- | :--- | :--- |
| **Primus / SecLM / Foundation-Sec** (Trend Micro AI Lab, industry labs, 2025–2026) | Continual pretraining on CTI, CVEs, ATT&CK, code + instruction tuning + reasoning distillation / RLVR (e.g., *GooseReason-Cyber*) | Strong semantic reasoning, threat-hunting Q&A, detection rule synthesis (+10–16% vs base LLMs) | 8B–70B params, $O(N^2)$ attention; tokenizes telemetry as prose (loses continuous $\Delta t$ and graph causality); prompt-injection surface in attacker logs; no finite-sample FPR guarantee |
| **LogLM / Telemetry Foundation Models** (e.g., *DeepTempo* style) | Vertical pretraining on EDR/IAM/network flow grammars | Cross-environment generalization vs static anomaly rules | Still token-centric sequence modeling; heavy inference cost relative to raw event firehose (millions of events/sec) |

**Takeaway for Aegis-CTM:** SecLLMs belong in **Tier-2 deferred triage / natural-language explanation** (invoked on $<0.1\%$ of ambiguous alerts), *never* in the Tier-1 real-time inline telemetry hot path.

---

## Pillar 2: Provenance-Based Intrusion Detection (PIDS / GNNs)

| System | Venue | Core Mechanism | Major Advance | Documented Limitation |
| :--- | :--- | :--- | :--- | :--- |
| **KAIROS** | IEEE S&P 2024 | Temporal GNN encoder-decoder on whole-system provenance | Timeliness + attack-agnostic compact summary graphs | High graph reconstruction overhead; complex tuning |
| **MAGIC** | USENIX Security 2024 | Mask graph representation learning for benign entity footprints | Multi-granularity APT detection without heavy runtime traversal | Threshold sensitivity; offline/windowed assumptions |
| **FLASH** | IEEE S&P 2024 | Word2Vec semantic encoder + GraphSAGE + embedding recycling DB | Reduces GNN inference latency via caching | Brittle string semantics; black-box opacity |
| **ORTHRUS** | USENIX Security 2025 | Spatio-temporal GNN + aggressive dependency pruning | Breakthrough **Quality of Attribution (QoA)** — slashes analyst inspection workload by orders of magnitude | Strict temporal dependency mapping; still GNN-heavy |
| **PROVSYN** | RAID 2026 | Heterogeneous graph synthesis via LLM-guided generation | Mitigates extreme provenance class imbalance | Synthetic-to-real gap risks |

### Crucial Reality Checks (2022–2026)

1. **Bilot et al. — *"Sometimes Simpler is Better"* (USENIX Security 2025/2026):** Unified benchmark of 8 SOTA PIDS models revealed that **a much simpler neural network matches or beats complex GNNs** on most DARPA datasets while avoiding 9 adoption-blocking shortcomings:
   - Evaluation biases / data leakage
   - High computational overhead
   - Memory explosion (graph bloat)
   - Fragility to environment variations
   - Non-SOC evaluation metrics (ignoring alert fatigue / MTTD)
   - Adversarial manipulation fragility
   - Offline/windowing assumptions (not true streaming)
   - Deployment/bootstrapping friction
   - Black-box opacity
2. **Goyal et al. (NDSS 2023) & PROVNINJA (2024–2025):** Showed that **mimicry attacks** (embedding benign execution patterns/calls to imitate normal programs) can degrade provenance-graph IDS detection drastically — approaching **100% evasion** when detectors rely on local structural/statistical averages without causal invariants!
3. **Arp et al. — *"Dos and Don'ts of Machine Learning in Computer Security"* (USENIX Security 2022):** Cataloged 10 systemic pitfalls: sampling bias, label inaccuracy, data snooping/temporal leakage, spurious correlations/shortcut learning, biased parameters, inappropriate baselines, inappropriate metrics, **base-rate fallacy**, lab-only evaluation, and neglecting adversarial dynamics.

**Takeaway for Aegis-CTM:** Every component must be **simpler than message-passing GNNs**, strictly streaming with **bounded memory**, resistant to **mimicry chaff**, and validated through a **mandatory ablation ladder** starting from trivial baselines!

---

## Pillar 3: Linear State Space Models (Mamba / SSMs) in Cybersecurity

| System | Domain | Mechanism | Strength | Structural Gap |
| :--- | :--- | :--- | :--- | :--- |
| **Mambark** (Datadog) | Fleet-scale event telemetry | Selective SSM (~97M params), next-event NLL scoring | $O(N)$ linear scaling over billions of events; shared vocabulary | Flattens multi-actor causal graph into 1D stream; wastes capacity predicting noisy raw event tokens |
| **NIDS-Mamba** (2025) | IoT / Network IDS | Sparse attention + lightweight SSM (~1.12M params, ~5.4 MB) | Edge-feasible; strong MCC/AUC on NF-UNSW-NB15 / CIC-IDS2018 | Flow-only view; lacks cross-entity host provenance & taint |
| **LogMamba** (2025) | System log anomaly detection | Bidirectional selective SSM + frequency analysis | High F1 on HDFS/BGL/Thunderbird | Offline/bidirectional assumption; no adversarial chaff analysis |
| **MambaITD** (2025–2026) | Insider threat detection | Cross-modal Mamba + adaptive thresholding | Multi-source log alignment | Vulnerable to poisoning of adaptive threshold / cross-user mixing |

**Takeaway for Aegis-CTM:** Linear $O(N)$ streaming is *essential*, but **global 1D state mixing is fatal in adversarial security** because an attacker on one host/process can flood noise to corrupt the state vector. Aegis-CTM replaces global 1D state with **entity-isolated associative memory coupled by directed causal edges**.

---

## Pillar 4: Frontier Sequence, Continuous-Time, & Predictive Architectures (2024–2026)

| Architecture / Concept | Source | Core Mathematical Idea | Role in Aegis-CTM |
| :--- | :--- | :--- | :--- |
| **Titans / MIRAS** | Google Research (2025) | Test-time neural memory updated by *surprise* gradient with adaptive forgetting; scales >2M context | Motivates **surprise-gated write strength** $\beta_t$ so routine benign chatter doesn't overwrite rare suspicious bindings |
| **Gated DeltaNet** | Yang, Kautz & Hatamizadeh (ICLR 2025) | $S_t = a_t S_{t-1}(I - \beta_t k_t k_t^\top) + \beta_t v_t k_t^\top$ (generalized Householder erase-and-write) | Exact core memory update rule — **restricted to contractive regime** $\beta_t \in [0, 1]$, $\|k_t\|_2 = 1$ for provable BIBO stability |
| **Stable Gated DeltaNet-2** | 2025–2026 follow-up | Highlights asymmetric non-normal state drift in long sequences | Directly motivates our **norm-bounded symmetric erasure & decay-regulated write** |
| **CfC (Closed-Form Continuous-Time)** | Hasani et al. (Nature MI 2022) & 2024–2026 IDS hybrids | Closed-form exponential decay with input-dependent time constants (no ODE solver) | Models irregular asynchronous telemetry spanning **$\mu$s (AI agent burst) to weeks (APT)** |
| **JEPA / TS-JEPA / Malware-JEPA** | LeCun; 2024–2026 time-series & graph JEPAs | Predict **abstract latent representations** of future/masked segments instead of raw tokens/bytes | Eliminates wasted capacity on high-entropy benign noise (PIDs, UUIDs, ephemeral ports) |
| **SIGReg (LeJEPA)** | 2025–2026 | Sketched Isotropic Gaussian Regularization via random 1D projections + Epps-Pulley characteristic function | Single-hyperparameter collapse prevention constraining *all* moments (simpler & tighter than 3-term VICReg) |
| **Hyperbolic GNNs** | 2024–2026 NIDS/topology papers | Negative-curvature embeddings for hierarchical/power-law networks | *Evaluated & deferred* (ADR-002): adds Riemannian optimization complexity without clear gain over bounded entity memory until Phase 3 ablation proves otherwise |

---

## Pillar 5: Robust Conformal Calibration & Neuro-Symbolic Defense

| Concept | Key Finding (2024–2026) | Implication for Aegis-CTM |
| :--- | :--- | :--- |
| **CoFIDS & Dual-Threshold Conformal Deferral** (2026) | Conformal p-values unify supervised & unsupervised OOD scores under finite-sample FPR bounds; dual thresholds auto-close / defer / escalate | Eliminates ad-hoc F1 tuning & solves base-rate alert fatigue |
| **Calibration Poisoning & Trimmed Quantiles** (ICML/OpenReview 2025–2026) | Upper-tail contamination fraction $\epsilon$ collapses standard split conformal at $\epsilon = \alpha$ (operating level shifts to $\min(\frac{1-\alpha}{1-\epsilon}, 1)$). **Trimmed-quantile rule** with $\alpha' = \alpha(1+2\epsilon)$ keeps drift at $O(\alpha\epsilon^2)$ and retains >97% power | Mandatory defense for our adaptive calibration buffer |
| **Poisoning-Resistant TTA / Online Learning** (2024–2026) | Streaming test-time adaptation loops become attack vectors unless gated by invariant firewalls | Symbolic invariant firewall strictly blocks suspicious/tainted events from updating baselines |
| **OCSF + MITRE ATT&CK / D3FEND** | Vendor-agnostic telemetry schema + offensive/defensive ontologies | Enables cross-host/cross-OS normalization and actionable, auditable SOC playbooks |

---

## Prior-Art Comparison Matrix (Why Aegis-CTM Is Distinct)

| Property | SecLLM (Primus/SecLM) | PIDS GNN (KAIROS/ORTHRUS) | Pure SSM (Mambark/LogMamba) | Static ML / AE | **Aegis-CTM (Ours)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **$O(1)$ per-event streaming memory** | No ($O(N)$ KV) | No (graph bloat) | Yes | Yes | **Yes (bounded hash bank)** |
| **Cross-actor isolation (anti-chaff)** | Partial | Yes | **No (1D mixing)** | N/A | **Yes (per-entity state)** |
| **Continuous $\mu$s–week $\Delta t$ handling** | Poor | Approximate | Discrete step | Poor | **Yes (dual-timescale CfC)** |
| **Un-washable causal lineage (anti-mimicry)** | No | Vulnerable | No | No | **Yes (monotonic taint)** |
| **Latent capability prediction (not raw noise)** | No (next-token) | Reconstruction | Next-token NLL | Reconstruction | **Yes (JEPA + SIGReg)** |
| **Prompt-injection immune** | **No** | Yes | Partial | Yes | **Yes (no raw LLM hot path)** |
| **Built-in compact attribution (QoA)** | Hallucination risk | ORTHRUS only | No | No | **Yes (top-$K$ ring-buffer)** |
| **Poisoning-resistant FPR calibration** | No | No | No | Static only | **Yes (firewall + trimmed CP)** |
| **Native Purple-Team evasion margin mode** | Prompt-based | No | No | No | **Yes (built-in)** |
| **Runs on CPU / Edge (<10 MB Micro)** | No (GBs GPU) | No | Partial | Yes | **Yes (<8 MB Micro)** |

To our knowledge from this survey, **no existing system combines** (1) OCSF capability-boundary lifting, (2) entity-isolated contractive dual-timescale Delta-CfC memory, (3) monotonic taint preservation + top-$K$ energy-weighted attribution ring-buffer, (4) SIGReg-regularized capability-space JEPA, and (5) symbolic-firewall + trimmed-quantile conformal deferral in one minimal, provably stable streaming architecture.
