# 06 — Severity-Adaptive Elastic Defense & Expanded Capability Blueprint

> **Upgrade from v0.1 → v0.2:** Moving beyond a static endpoint/flow detector toward a **multi-domain, anticipatory, epistemic-aware, severity-elastic cyber defense architecture**.

---

## Part A: Deep Expansion of Defense Domains & Edge Cases

Modern compromises rarely stay inside one silo (e.g., a phishing pretext triggers an OAuth hijack, abuses an AI/MCP tool, pivots through a K8s service account, stages encrypted chunks via DNS/QUIC, and triggers an OT or financial API action). Rather than building nine incompatible models, **Aegis-CTM lifts all nine domains into one canonical capability-boundary manifold**:

| # | Defense Domain | Key Telemetry / Entities | Subtle Attack Classes Covered |
| :--- | :--- | :--- | :--- |
| **1** | **OS / Endpoint / Container / eBPF** | Processes, files, memory maps, sockets, syscalls, cgroups | Fileless loaders, rootkits, container escape, audit tampering |
| **2** | **Encrypted Network & Covert Channels** | Flow metadata, TLS/JA4 fingerprints, packet-size & inter-arrival timing, DNS/QUIC | Zero-DPI C2 beacons, timing covert channels, DNS tunneling, JA4 mismatch |
| **3** | **Identity, IAM, SSO & Machine Identity** | Users, OAuth tokens, service accounts, Kerberos tickets, MFA events | Token replay, impossible travel, shadow-admin creation, privilege creep |
| **4** | **Cloud-Native, K8s & API Logic** | API gateways, IAM roles, secrets stores, pods, serverless functions | BOLA/IDOR scraping, SSRF pivot chains, secrets sweeps, cross-account assume-role |
| **5** | **AI-Native & Agentic Surfaces** | `AI_AGENT`, `TOOL_MCP`, prompts, RAG stores, vector DBs, compute APIs | Prompt injection → tool abuse, MCP exploit, RAG/memory poisoning, LLMJacking, **multi-agent collusion** |
| **6** | **OT / ICS / IoT / Mobile / Edge** | Modbus/OPC-UA commands, CAN bus, Android/mobile permissions, sensors | Safety-envelope drift, abnormal actuation timing, stalkerware, air-gapped USB pivots |
| **7** | **CI/CD & Supply-Chain Integrity** | Build runners, packages, commit/signature refs, artifact hashes | Malicious post-install hooks, build-to-runtime provenance drift, dependency hijacking |
| **8** | **Insider Threat & Living-off-the-Land** | Legitimate creds + standard admin binaries over days/weeks | Out-of-role gradual staging, low-and-slow data drips, off-hours mass access |
| **9** | **Cross-Modal Social & Financial Correlation** | Email/chat metadata, link redirects, approval workflows, payment APIs | BEC escalation chains linking external message → credential/bank/API change |

---

## Part B: Emergent Capabilities Beyond Binary Detection (`0` / `1`)

1. **Anticipatory Next-Stage Prediction (Preemption):**
   Instead of only scoring *what just happened*, at elevated severity the JEPA head performs multi-horizon rollout ($h \in \{1, 3, 5\}$) in capability space to output the **top-$K$ most probable next kill-chain transitions** (e.g., *`CRED_STORE` → `LATERAL_HOP` / `EXFIL`*). Defenders can pre-segment or pre-revoke *before* impact completes.
2. **Distributed Swarm Fan-In Detection:**
   Addresses the classic blind spot of pure per-source tracking: 100 distinct IPs/agents each sending 1 harmless-looking probe stay under every per-source threshold. Aegis-CTM couples **per-source state** with **target-entity & role-cohort fan-in counters** so synchronized low-volume swarms surface immediately.
3. **Epistemic Blind-Spot vs. Benign Confidence Separation:**
   A static detector outputs `score = 0.0` both when *everything is healthy* and when *logging was silently dropped*. Aegis-CTM tracks **telemetry expectation residuals per host/domain** and outputs a separate **`observability_confidence` $\in [0, 1]$** so *silence from broken sensors never masquerades as "all clear"*.
4. **Active Deception & Trap Orchestration:**
   When severity enters `S2–S3` (ambiguous but suspicious probing), Aegis-CTM can recommend deploying **low-blast-radius honeytokens, decoy credentials, or tar-pit paths** targeted at the suspected entity. Autonomous offensive agents interacting with them collapse uncertainty instantaneously (SNR → ∞).
5. **Counterfactual Minimal-Cut Containment:**
   Using the compact causal attribution subgraph, simulate *"what if we sever entity/edge $X$?"* to pick the **minimum-disruption containment action** (e.g., revoke 1 OAuth token instead of isolating a 200-host subnet).
6. **Dual-Clock Tamper Resistance:**
   Every event carries both `event_time` (sensor-reported) and `ingest_time` (monotonic receiver clock). Large $|\text{event\_time} - \text{ingest\_time}|$ or backward jumps flag **log backdating / replay / clock-skew evasion** without crashing continuous-time CfC decay.
7. **Privacy-Preserving Federated Collective Defense:**
   Nodes can exchange *signed, differentially noisy capability-transition summaries and verified symbolic invariants* — **zero raw logs, zero PII, zero IPs, zero customer secrets** — so a zero-day pattern observed on one node inoculates the fleet.
8. **Degraded / Offline / Battery-Aware Survival:**
   Because the core runtime is zero-dependency, bounded RAM, and supports `S0` fast-path skipping, it runs continuously on mobile/ARM64/IoT/air-gapped nodes and reconciles compact signed digests upon reconnection.

---

## Part C: Severity-Adaptive Elastic Architecture (`S0`–`S4`)

> **Key Principle:** *A fixed model wastes 99% of its compute on noise and starves the 0.1% of moments that actually matter.*

Aegis-CTM maintains a continuous, **entity- and neighborhood-scoped severity field** $\Sigma(v, t) \in [0, 1]$ mapped to five operational tiers:

| Tier | $\Sigma(v, t)$ Range | Operational Meaning | Default Trigger Example |
| :--- | :---: | :--- | :--- |
| **`S0_AMBIENT`** | `[0.00, 0.20)` | Normal baseline operation | Routine heartbeats, expected cron/API traffic |
| **`S1_WATCH`** | `[0.20, 0.40)` | Subtle drift or mild curiosity | New destination, minor cadence shift, low epistemic coverage |
| **`S2_ELEVATED`** | `[0.40, 0.65)` | Suspicious multi-signal or tainted anomaly | Untrusted taint + unusual capability jump, swarm fan-in uptick |
| **`S3_HIGH`** | `[0.65, 0.85)` | Probable active intrusion / high-value asset risk | Credential access from tainted lineage, privilege jump, rapid agent loop |
| **`S4_CRITICAL`** | `[0.85, 1.00]` | Active breach, exfil, impact, or defense tamper | Audit tamper, honeytoken hit, cred/mem taint → egress, confirmed chain |

### 1. Severity State Dynamics (Anti-Sleep-to-Reset & Asset-Aware)

Given raw event evidence score $u_t \in [0, 1]$ combining:
- normalized neural surprise $\tilde{\mathcal{E}}(e_t)$,
- symbolic invariant severity floor $I_t \in \{0, 0.35, 0.55, 0.80, 1.0\}$,
- kill-chain progression factor $K_t$ (monotonically boosted as distinct ATT&CK stages chain on linked taint),
- swarm fan-in factor $F_t$,
- **epistemic blind-spot modifier** $B_t$ (missing expected telemetry prevents false reassurance),

weighted by **asset criticality** $W_{\text{asset}}(v) \in [0.25, 1.50]$ (e.g., ephemeral sandbox = `0.35`, workstation = `0.75`, CI runner = `1.0`, prod DB / IdP / AI orchestrator / root CA = `1.35–1.50`):

$$\tilde{u}_t = \operatorname{clip}\!\big(u_t \cdot W_{\text{asset}}(v),\ 0,\ 1\big)$$

With **hard symbolic override** ($\Sigma_{\text{cand}} = \max(\tilde{u}_t, I_t)$ so critical physical violations like `audit_tamper` or `honeytoken` escalate instantaneously regardless of asset weight!), update the severity field via **asymmetric continuous-time hysteresis**:

$$\Sigma_t = \begin{cases}
\alpha_{\text{up}}\,\Sigma_{\text{cand}} + (1 - \alpha_{\text{up}})\,\Sigma_{t^-} & \text{if } \Sigma_{\text{cand}} \ge \Sigma_{t^-} \quad (\text{fast rise: } \alpha_{\text{up}} \approx 0.70\text{–}1.0) \\
\max\!\big(0,\ \Sigma_{t^-} \cdot e^{-\lambda_{\text{down}}\,\Delta\tau}\big) & \text{if } \Sigma_{\text{cand}} < \Sigma_{t^-} \quad (\text{slow cautious decay})
\end{cases}$$

**Why this defeats "sleep-to-reset-severity" attacks:** Pausing for 30 seconds or injecting 1,000 normal events cannot drop an `S4` host back to `S0`! Cool-down requires sustained quiet over a tier-dependent half-life (e.g., minutes at `S1`, hours at `S3–S4`, or explicit analyst acknowledgment after remediation).

**Blast-Radius Coupling (Local → Neighborhood → Fleet):**
When entity $u$ reaches `S2+`, an edge $u \to v$ propagates a **damped neighborhood severity bump**:
$$\Sigma_{\text{neighbor}}(v) \leftarrow \max\!\big(\Sigma(v),\ \kappa_{\text{spread}} \cdot \Sigma(u)\big), \qquad \kappa_{\text{spread}} \in [0.4, 0.7]$$
strictly along *active causal edges*, **never globally across unrelated clean hosts** (preventing fleet-wide alert storms!).

### 2. Six Elastic Control Axes Driven by $\Sigma(v, t)$

For every event, the Severity-Adaptive Elastic Controller emits a concrete `ElasticPolicy` vector:

| Control Axis | `S0_AMBIENT` | `S1_WATCH` | `S2_ELEVATED` | `S3_HIGH` | `S4_CRITICAL` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Compute Depth** | `FAST_PATH` (skip heavy rollout) | `STANDARD` (full Delta-CfC + JEPA) | `STANDARD+` (+ multi-step taint audit) | `DEEP` (+ 3-step rollout & causal trace) | `FORENSIC_MAX` (+ 5-step rollout, minimal-cut sim, Tier-2 SecLM) |
| **2. Memory Decay Ceiling ($a_{\max}$)** | `0.99` (normal aging) | `0.995` | `0.999` (stretch horizon) | `0.9999` (pin blast radius) | `0.99999` (forensic freeze, zero eviction) |
| **3. Attribution Buffer ($K_{\text{attr}}$)** | `4` | `8` | `16` | `32` | `128` (forensic spill pool) |
| **4. Active Sensing Demand** | `COARSE` (headers only) | `STANDARD` | `DETAILED` (args/flow timing) | `FULL` (stack/mem/payload hashes) | `CAPTURE_ALL` (signed forensic bundle) |
| **5. Scoped Conformal $\alpha_{\text{eff}}$** | $\alpha_0$ (e.g. `1e-4`, quiet!) | $2\alpha_0$ | $5\alpha_0$ | $15\alpha_0$ (high-recall locally) | $40\alpha_0$ (catch every lateral step!) |
| **6. Baseline Adaptation Gate** | Normal (firewall-guarded) | Tightened guard | **FROZEN (entity + neighbors)** | **FROZEN + snapshot** | **FROZEN + immutable forensic lock** |

*(Crucial note: notice that because 99%+ of benign traffic stays at `S0_AMBIENT` where `FAST_PATH` + `COARSE` sensing + `K=4` runs, **average system overhead actually drops** compared to a fixed model — while peak defensive precision, retention, and forensic clarity during a real incident multiply!)*

### 3. Defense Against **Severity-Fatigue / Alert-Storm DoS**

An adaptive adversary might deliberately flood noisy probes on low-value assets to force `S4` everywhere, burn CPU/RAM on deep rollouts, and bury real intrusions in alerts!
Aegis-CTM enforces **three hard structural caps**:
1. **Per-Entity / Per-Host Elastic Compute Budget:** `DEEP` / `FORENSIC_MAX` slots are capped per second; overflow queues prioritize by **`asset_criticality × chain_stage × symbolic_severity`** — junk noisy scanners cannot starve a Domain Controller or Prod DB!
2. **Scoped Conformal Multiplier:** Rising $\alpha_{\text{eff}}(\Sigma)$ applies **strictly inside the tainted causal neighborhood** of the incident, leaving clean hosts at ultra-quiet $\alpha_0 = 10^{-4}$!
3. **Probe-Noise Separation:** Unauthenticated failed external probes that never cross a trust boundary or set sensitive taint saturate at `S1–S2` (aggregated into one summary alert) instead of triggering `S4` breach mode!

---

## Part D: Dual Safety Check (Preventing Self-Sabotage)

Even at `S4_CRITICAL`, **automated response follows Tiered Reversible Autonomy**:
- **Auto-allowed (reversible, low blast radius):** turn up sensing, pin forensic ring-buffer, freeze baseline updates, deploy decoy honeytoken, rate-limit untrusted egress on confirmed `S4` leaf, emit signed minimal-cut playbook.
- **Requires policy/human cryptographic sign-off (high impact):** killing production DBs/controllers, wiping credentials globally, disconnecting core network segments, modifying enterprise IAM policies.
