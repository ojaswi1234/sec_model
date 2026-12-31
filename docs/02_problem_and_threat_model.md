# 02 — Problem Statement, Threat Model & Defensive Requirements

## 1. The Asymmetric Shift: AI-Accelerated Offense

Modern defenders face adversaries using frontier LLMs and autonomous offensive agent frameworks (e.g., automated recon/exploit/pivot loops reported in 2025–2026 threat intelligence) to compress multi-stage intrusion cycles from days to **minutes or seconds**.

This breaks legacy defense assumptions:
- **Polymorphism is nearly free:** Scripts, payloads, phishing pretexts, malware loaders, and C2 phrasing are mutated per target in milliseconds. Signature and hash-based controls decay immediately.
- **Verification asymmetry:** Offensive agents receive crisp binary feedback (*did the exploit/credential work?*). Defenders must cover *every* host, API, identity, and AI integration layer (e.g., tool-calling / MCP surfaces).
- **SOC math collapse:** An analyst takes ~15–30 minutes to triage a complex alert while automated probing produces thousands of event variations per hour. At $10^7$ benign events/day, even a **1% FPR** yields **100,000 false alerts/day** (the base-rate fallacy).

---

## 2. Explicit Threat Model (Who & What We Defend Against)

We model an adaptive, resource-bounded adversary with **white-box or grey-box knowledge** of the defender's ML architecture (Kerckhoffs's principle for defensive ML):

| Threat Vector | Adversary Action | Failure Mode in Existing ML | Required Aegis-CTM Defense |
| :--- | :--- | :--- | :--- |
| **T1 — Polymorphic / Zero-Day Payloads** | AI-generated scripts, obfuscated CLI args, novel binary loaders | Signatures, Word2Vec paths, closed-set classifiers miss completely | Capability-boundary lifting + unsupervised JEPA latent surprise |
| **T2 — Autonomous Agent Burst Loops** | High-speed probe-adapt-retry across ports, APIs, tools, IAM | Static thresholds ignore sub-second behavioral cadence | Fast-timescale CfC continuous-time memory |
| **T3 — Low-and-Slow APT Campaigns** | Days/weeks dwell time between initial access, discovery, and egress | Fixed sliding windows forget early steps | Slow-timescale memory + monotonic causal taint lineage |
| **T4 — Mimicry & Additive Chaff Injection** | Interleave thousands of benign syscalls/requests around malicious steps (*Goyal et al.*, *PROVNINJA*) | Provenance GNN reconstruction averages out the anomaly; 1D SSM flushes hidden state | Entity-isolated state + surprise-gated delta write + monotonic taint bits |
| **T5 — Memory Saturation / Entity-ID DoS** | Spawn huge numbers of dummy PIDs/flows/sockets to evict target state | Unbounded graph OOM or LRU eviction of real attacker state | Two-tier pinned risk shard + role-pool fallback + host churn energy spike |
| **T6 — Adversarial Log / Prompt Injection** | Embed malicious instructions or fake benign markers in CLI strings, HTTP User-Agents, filenames | SecLLMs reading raw telemetry get hijacked or suppressed | Zero LLM in Tier-1 hot path; bounded numeric/shape feature encoding |
| **T7 — Calibration & Adaptation Poisoning** | Slowly inject high-score borderline anomalies into online adaptation/calibration stream | Standard split conformal collapses at $\epsilon = \alpha$; TTA drifts to accept attacks | Symbolic invariant firewall + trimmed-quantile conformal rule ($\alpha' = \alpha(1+2\epsilon)$) |
| **T8 — Living-off-the-Land (LOTL)** | Abuse legitimate admin binaries (`powershell`, `ssh`, `curl`, `sudo`, `python`) | Single-event classifiers see normal binaries | Multi-step cross-boundary taint + timing cadence + Tier-2 escalation for ambiguous semantics |
| **T9 — AI Pipeline / Tool-Use Abuse** | Exploiting enterprise AI agents, MCP servers, token/credential harvesting (*LLMJacking*) | Legacy EDR/NIDS lack `agent`/`tool`/`mcp` entity types | First-class `agent` / `tool` / `cred` entity types & capability flags in OCSF schema |
| **T10 — Audit Evasion** | Attempting to disable logging, clear event logs, or detach sensors | Missing telemetry creates silent blind spots | Symbolic audit-tamper invariant + Purple-Team telemetry coverage auditor |

### Explicitly Out of Scope (Honest Boundaries)
- **Hardware side-channels / firmware implants below OS/hypervisor visibility** (if no telemetry exists, ML cannot invent it).
- **Purely semantic social-engineering text** (e.g., deciding whether an email invoice is legally fraudulent with zero behavioral/header/link anomaly) — better handled by a specialized Tier-2 NLP/LLM classifier.
- **Zero-telemetry offensive exploit generation** — Aegis-CTM is strictly **defensive** (Blue + Purple validation / detection / hardening).

---

## 3. Stakeholder Operational Requirements

### Blue Team (SOC Analysts, Detection Engineers, Incident Responders)
1. **Strict False-Alarm Budget:** Operate at configurable $\text{FPR} \le 10^{-4}$ (and report Recall at $10^{-3}, 10^{-4}, 10^{-5}$ FPR, never raw accuracy!).
2. **High Quality of Attribution (QoA):** Every escalated alert must return a **compact causal chain (target $\le 20$ nodes/edges)** with exact timestamps, entity roles, taint provenance, and matched ATT&CK/D3FEND tags — *not* a 5,000-node hairball.
3. **Sub-Millisecond Streaming Latency:** Process telemetry strictly online ($O(1)$ amortized per event), bounded RAM, no offline window waits.
4. **Tiered Human-in-the-Loop Autonomy:** 3-way output (`AUTO_CLOSE`, `DEFER_ENRICH`, `HIGH_CONF_CONTAIN`) with auditable reasoning chains; destructive containment requires policy/human sign-off unless explicitly pre-authorized.
5. **Cross-Host Portability:** Onboard new hosts/tenants via a lightweight guarded calibration window, not full retraining.

### Purple Team & Ethical Hackers (Defensive Validation)
1. **Coverage & Blind-Spot Auditing:** Flag missing log sources/edge types along critical capability paths (e.g., *"no process-to-credential read visibility on host X"*).
2. **Adversary Emulation Scoring:** Replay standardized benign + authorized red-team traces (OTRF/Mordor, Atomic Red Team, DARPA TC) and measure **MTTD (in events and wall-clock seconds)**, **kill-chain stage caught**, and **QoA precision/recall**.
3. **Evasion-Margin Quantification:** Automatically measure how much benign chaff, timing jitter, or path splitting is required to push an emulated attack's score below the conformal threshold — surfacing detection weaknesses *before* real attackers find them.

### Data Privacy & Safety Requirements
- Raw sensitive command arguments, tokens, and PII are **never** retained in long-term model state (only hashed entity keys + fixed-size capability/shape vectors + bounded ring-buffer metadata).
- Symbolic invariants are stored in human-auditable, version-controlled declarative code — never opaque weights.
