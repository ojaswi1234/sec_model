# 04 — Evaluation Protocol, Ablation Ladder & Kill-Criteria

This plan directly enforces the lessons of **Arp et al. (USENIX Security 2022)** (*10 ML-Sec Pitfalls*) and **Bilot et al. (USENIX Security 2025/2026)** (*"Sometimes Simpler is Better"*).

> **Core Rule:** *No architectural component survives into Phase 3 unless it strictly beats its simpler predecessor under leakage-free, adversarial, SOC-grounded evaluation.*

---

## 1. Anti-Pitfall Checklist (Arp et al. & Bilot et al.)

| Pitfall | Mandatory Enforcement in Aegis-CTM |
| :--- | :--- |
| Temporal / spatial data leakage | **Strict chronological split** (train on past days, calibrate on held-out later benign days, test on future unseen days + attacks). Zero random shuffling! |
| Cross-host snooping | Separate **in-host future** tests AND **leave-one-host-out** cross-environment generalization tests. |
| Shortcut learning | Feature ablation check: mask IP/PID/hostname/temp-path strings and confirm performance does not collapse. |
| Base-rate fallacy | **Never report raw Accuracy as a headline metric.** Report **Recall@FPR $\in \{10^{-3}, 10^{-4}, 10^{-5}\}$**, **PR-AUC**, **MCC**, and **False Alerts / 1M Events**. |
| Poor baselines | Always compare against **strong simple baselines** (A0: frequency/z-score, IsolationForest, Light/MLP classifier) before claiming neural novelty! |
| Ignored Quality of Attribution (QoA) | Measure **node-level Precision, Recall, and mean attributed subgraph size** (target $\le 20$ nodes, per *ORTHRUS*). |
| Ignored operational latency | Measure **p50 / p95 / p99 per-event latency ($\mu$s)**, peak **RAM (MB)**, and **MTTD (events & wall-clock seconds to first kill-chain alert)**. |
| Offline-only evaluation | Run the exact same streaming loop (`process_event(e)`) in evaluation as in production — zero future peeking! |
| Ignored adaptive adversary | Run the **Adversarial Evasion Suite** (below) as a first-class benchmark column, not an afterthought. |

---

## 2. Mandatory Ablation Ladder (A0 $\to$ A6)

Each step adds **one** isolated mechanism to its predecessor:

| Stage | Model Variant | Isolated Hypothesis Being Tested | Keep / Kill Criterion |
| :--- | :--- | :--- | :--- |
| **A0** | **Simple Baseline** (OCSF feature counts + IsolationForest / tiny MLP) | Establishes Bilot et al. lower bound | Always kept as reference anchor |
| **A1** | **+ Canonical Capability-Boundary Lifting** ($\mathbf{c}_t, \mathbf{s}_t$, no raw strings) | Does syntax-invariant lifting improve cross-host & polymorphic zero-day Recall? | Keep if polymorphic / cross-host Recall@FPR$10^{-4}$ improves $\ge +3\%$ |
| **A2** | **+ Entity-Indexed Dual-Timescale Delta-CfC Memory** (diagonal vs low-rank vs full matrix) | Does isolated continuous-time memory catch slow APTs & agent bursts and beat global 1D SSM on chaff? | Keep if beats A1 on multi-step temporal attacks & beats 1D SSM under cross-actor flood |
| **A3** | **+ Monotonic Causal Taint Propagation** ($\mathbf{T}[v]$) | Does un-washable lineage defeat additive mimicry chaff? | Keep if evasion rate under 1,000-event mimicry drops sharply vs A2 |
| **A4** | **+ Capability-Space JEPA + SIGReg** (vs. reconstruction AE & vs. next-token NLL & vs. VICReg) | Does latent prediction beat raw reconstruction and eliminate high-entropy noise FPs? | Keep if beats reconstruction AE at FPR $\le 10^{-4}$ with stable effective rank ($\operatorname{erank}/d > 0.5$) |
| **A5** | **+ Top-$K$ Attribution Ring-Buffer + Symbolic Invariant Firewall** | Does it deliver high QoA ($\le 20$ nodes) and block online poisoning? | Keep if mean alert subgraph drops $>5\times$ & poisoning drift is blocked |
| **A6** | **+ Trimmed-Quantile Adaptive Conformal Gate** (vs. standard split conformal & static threshold) | Does it hold empirical FPR $\le \alpha$ & retain recall under $\epsilon$-contamination? | Keep if retains $>90\%$ recall at $\epsilon = \alpha$ where standard CP collapses |

---

## 3. Public Benchmark Roadmap

| Phase | Dataset / Source | Telemetry Type | Role |
| :--- | :--- | :--- | :--- |
| **Phase 2 (Local Micro)** | Custom **Synthetic OCSF Causal Stream Generator** (`normal` + `agent burst` + `slow APT` + `chaff mimicry` + `calibration poisoning` + `PID flood`) | Process, File, Sock, Auth, AI/MCP | Fast deterministic unit tests, ablations A0–A6, formal bound verification on Termux ARM64 |
| **Phase 2–3** | **OTRF / Mordor** & **Atomic Red Team** traces (converted to OCSF) | Windows Sysmon / PowerShell / Auth | MITRE ATT&CK technique recall & MTTD |
| **Phase 3** | **BETH** | Linux eBPF host syscalls | High-volume realistic noise, extreme imbalance |
| **Phase 3** | **DARPA TC E3 / E5** & **OpTC** | Whole-system provenance graphs | Head-to-head comparison vs *KAIROS, MAGIC, FLASH, ORTHRUS*, and *Bilot* baseline |
| **Phase 3** | **LANL** enterprise dataset | Enterprise auth, process, DNS, NetFlow | Long-horizon lateral movement & slow-and-low APTs |
| **Phase 3** | **NF-UNSW-NB15 / NF-CSE-CIC-IDS2018** | Standardized NetFlow | Cross-check vs *NIDS-Mamba* / flow baselines |

---

## 4. Mandatory Adversarial Red-Team Stress Suite (Purple-Team Evaluation)

1. **Cross-Actor Flood Test:** Inject $10^5$ noisy benign events on sibling hosts/PIDs during an attack. *Pass condition:* victim score change $\approx 0$ (exact isolation).
2. **Additive Mimicry Chaff Test:** Interleave $10^2, 10^3, 10^4$ benign events between kill-chain stages (*Goyal et al.* / *PROVNINJA* style). *Pass condition:* taint lineage preserved, attack still detected.
3. **Ephemeral PID-Spray / Memory DoS:** Spawn $5 \times 10^4$ dummy short-lived PIDs. *Pass condition:* pinned tainted entities are NOT evicted; host churn metric spikes.
4. **Polymorphic Feature Perturbation:** Randomize hashes, filenames, IPs, ports, and CLI padding/encoding while preserving attack capability effect. *Pass condition:* negligible Recall drop.
5. **Calibration Poisoning Test:** Contaminate $\epsilon \in \{0.5\%, 1\%, 2\%, 5\%, 10\%\}$ of calibration stream with upper-tail anomalies. *Pass condition:* trimmed-quantile rule maintains high Recall where standard split conformal collapses.
6. **Prompt-Injection String Test:** Inject adversarial LLM override strings inside command lines / headers / filenames. *Pass condition:* **0.0% score shift** from semantic override text (architecturally immune).
7. **Representation Collapse Check:** Track $\operatorname{erank}(\mathbf{Z}) / d$ and per-dimension variance across every training checkpoint. *Pass condition:* no dimensional collapse.

---

## 5. Headline Metrics Table Template (Filled in Phase 2–3)

Every experiment logs:
- `recall_at_fpr_1e-3`, `recall_at_fpr_1e-4`, `recall_at_fpr_1e-5`
- `false_alerts_per_1m_events`
- `pr_auc`, `mcc`
- `mttd_events`, `mttd_seconds`
- `qoa_node_precision`, `qoa_node_recall`, `mean_subgraph_nodes`
- `evasion_rate_chaff_1k`, `recall_under_poison_5pct`
- `latency_p50_us`, `latency_p99_us`, `peak_ram_mb`, `param_count`
- `erank_ratio` (for JEPA checkpoints)
