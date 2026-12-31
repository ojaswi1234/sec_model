# 03 — Aegis-CTM Mathematical Architecture Specification

> **Architecture Name:** **Aegis-CTM** (*Causal Test-Time-Memory Joint-Embedding Predictive Architecture*)
> **Design Principle:** *Minimal, orthogonal, provably bounded, strictly streaming.* Every component carries an explicit mathematical role and an ablation kill-criterion in [04_evaluation_and_ablation_plan.md](04_evaluation_and_ablation_plan.md).

---

## High-Level Dataflow

```mermaid
flowchart LR
    E["Raw Telemetry (EDR, Net, IAM, Cloud, AI/MCP)"] --> L["1. OCSF Capability-Boundary Lifter"]
    L --> M["2. Entity-Indexed Dual-Timescale Contractive Delta-CfC Memory"]
    L --> T["3. Monotonic Causal Taint + Top-K Attribution Ring-Buffer"]
    M --> J["4. Capability-Space JEPA Predictor (SIGReg Regularized)"]
    T --> J
    J --> S["5. Symbolic ATT&CK/D3FEND Firewall"]
    S --> C["Trimmed-Quantile Conformal Gate"]
    C --> D1["AUTO_CLOSE (FPR bounded)"]
    C --> D2["DEFER_ENRICH (Compact Subgraph + Optional Tier-2 SecLM)"]
    C --> D3["CONTAIN_RECOMMEND (D3FEND Playbook)"]
    S -. "Blocks poisoned updates" .-> M
    S -. "Guards calibration buffer" .-> C
    J -. "Purple Mode: Evasion Margin" .-> P["Purple Team Validator"]
```

---

## Component 1: Canonical Capability-Boundary Event Lifting

Each incoming heterogeneous event is normalized (following OCSF taxonomy) into a fixed-structure tuple:

$$e_t = \langle u_t,\ v_t,\ r_t,\ \mathbf{c}_t,\ \mathbf{s}_t,\ \tau_t \rangle$$

- $u_t, v_t$: `(entity_key_hash, entity_type, role_id)` where `entity_type` $\in$ `{proc, file, sock, user, cred, svc, agent, tool, host, registry}`.
- $r_t \in \{0, \dots, R-1\}$: canonical interaction verb (`exec, read, write, connect, listen, auth, elevate, inject, invoke_tool, delete, modify_policy, dns_query, audit_tamper, ...`).
- $\mathbf{c}_t \in \mathbb{R}^{d_c}$: **invariant capability-boundary coordinates** (invariant to hash/IP/filename renaming):
  - `priv_src`, `priv_dst`, $\Delta\text{priv} = \text{priv\_dst} - \text{priv\_src}$
  - `trust_zone_src`, `trust_zone_dst`, `crosses_trust_boundary` $\in \{0, 1\}$
  - `is_egress`, `is_ingress`, `is_lateral`
  - `touches_cred_surface`, `touches_persistence`, `touches_kernel_or_mem`, `touches_audit_surface`, `is_ai_tool_boundary`
- $\mathbf{s}_t \in \mathbb{R}^{d_s}$: bounded, non-LLM structured payload-shape vector (byte length log-scale, Shannon entropy, printable/non-ASCII ratios, flag/operator counts, max token length, base64/hex indicator, numeric arg ratio, smart head+tail byte n-gram hash sketch capped at $L \le 512$ bytes). **Zero raw attacker strings enter an attention/prompt layer.**
- $\tau_t \in \mathbb{R}_{\ge 0}$: monotonic event timestamp in seconds.

Continuous inter-event gaps are mapped logarithmically to span **microseconds to weeks** without gradient explosion:

$$\phi(\Delta\tau) = \log\!\left(1 + \frac{\max(0, \Delta\tau)}{\tau_0}\right), \qquad \tau_0 = 10^{-3}\text{ s}$$

(e.g., $\Delta\tau = 1\text{ ms} \to 0.69$, $1\text{ s} \to 6.91$, $1\text{ hr} \to 15.1$, $7\text{ days} \to 20.2$.)

---

## Component 2: Entity-Indexed Dual-Timescale Contractive Delta-CfC Memory

### 2.1 Bounded Two-Tier State Table
Maintain a fixed-size hash table of capacity $B$ entity slots:
- **Protected Risk Shard** ($B_{\text{risk}} = \lfloor 0.2 B \rfloor$): pins entities with non-zero taint $\|\mathbf{T}[u]\|_\infty > \epsilon_T$ or recent elevated surprise. Untainted ephemeral noise cannot evict pinned entities.
- **General LRU Shard** ($B_{\text{gen}} = B - B_{\text{risk}}$): standard active entities; when load exceeds 80%, newly seen short-lived entities blend from a learned **hierarchical type-role prior** $\mathbf{M}_{\text{prior}}[\text{type}, \text{role}]$ (solves cold-start!).

Each entity slot $u$ stores two small associative matrices (fast & slow timescales) plus last-seen timestamp:

$$\mathbf{M}[u] = \Big(\mathbf{S}^{(f)}_u \in \mathbb{R}^{d_v \times d_k},\ \mathbf{S}^{(s)}_u \in \mathbb{R}^{d_v \times d_k},\ \tau^{\text{last}}_u\Big)$$

Total state memory is **strictly $O(B \cdot d_v d_k)$ — independent of stream length $T$** (no graph bloat!).

> **Phase 1 Sizing Discovery:** Because state memory scales quadratically in matrix width ($2 \cdot d_v d_k \cdot 4\text{ B}$ per entity in fp32), keeping raw fp32 footprints inside strict RAM caps (`<8 MB` Micro, `<64 MB` Base, `<512 MB` Fleet) requires compact widths ($d_k = d_v \in \{12, 16\}$) in [configs/aegis_tiers.json](../configs/aegis_tiers.json) — verified empirically by [scripts/verify_phase1_math.py](../scripts/verify_phase1_math.py) (`5.93 MB`, `46.34 MB`, `454.72 MB`). Phase 2 Ablation A2 will explicitly test diagonal/vector vs. low-rank vs. compact-matrix state capacity.

### 2.2 Input Encoding & Directed Causal Read
For event $e_t = (u \to v, r_t, \mathbf{c}_t, \mathbf{s}_t, \tau_t)$:

1. Build event embedding:
   $$\mathbf{x}_t = \operatorname{RMSNorm}\!\big(\mathbf{E}_r[r_t] + \mathbf{E}_{\text{type}}[\text{type}(u), \text{type}(v)] + \mathbf{W}_c \mathbf{c}_t + \mathbf{W}_s \mathbf{s}_t\big)$$
2. Compute query, unit-normalized key, and norm-bounded value:
   $$\mathbf{q}_t = \frac{\mathbf{W}_q \mathbf{x}_t}{\|\mathbf{W}_q \mathbf{x}_t\|_2 + \epsilon}, \qquad \mathbf{k}_t = \frac{\mathbf{W}_k \mathbf{x}_t}{\|\mathbf{W}_k \mathbf{x}_t\|_2 + \epsilon}, \qquad \mathbf{v}_t = V_{\max} \tanh(\mathbf{W}_v \mathbf{x}_t)$$
   *(Using unit-normalized $\mathbf{k}_t$ and bounded $\mathbf{v}_t$ is critical for Theorem 1!)*
3. Read directed causal summary from **source** entity $u$ (no $k$-hop graph traversal!):
   $$\mathbf{h}_{u \to v} = \sigma(\mathbf{W}_g [\mathbf{x}_t, \mathbf{c}_t]) \odot \big(\mathbf{S}^{(f)}_u \mathbf{q}_t + \mathbf{S}^{(s)}_u \mathbf{q}_t\big)$$
   Mix with destination's current state read: $\mathbf{o}_{t^-} = \mathbf{S}^{(f)}_v \mathbf{q}_t + \mathbf{S}^{(s)}_v \mathbf{q}_t$.

### 2.3 Closed-Form Continuous-Time Decay (CfC-Inspired)
For each timescale $m \in \{f, s\}$ with learned base rate bias $b_m$ (initialized fast $\approx 10^{-1}\text{ s}^{-1}$, slow $\approx 10^{-5}\text{ s}^{-1}$):

$$a^{(m)}_t = \exp\!\Big(-\operatorname{softplus}(\mathbf{w}_{\tau,m}^\top [\mathbf{x}_t, \mathbf{c}_t] + b_m) \cdot \phi(\Delta\tau_v)\Big) \in (0, a_{\max}]$$

with clamp $a_{\max} < 1$ (e.g., $0.9999$ for slow, $0.99$ for fast) ensuring non-zero forgetting even at $\Delta\tau = 0$.

### 2.4 Surprise-Gated Contractive Delta-Rule Update
Compute **prior prediction residual** before writing (Titans-inspired surprise gate):

$$\rho_t = \|\mathbf{v}_t - \mathbf{S}^{(f)}_v \mathbf{k}_t\|_2, \qquad \beta^{(m)}_t = \sigma\!\big(\mathbf{w}_{\beta,m}^\top [\mathbf{x}_t, \mathbf{c}_t, \mathbf{h}_{u\to v}, \rho_t]\big) \in (0, 1)$$

Construct combined write target $\tilde{\mathbf{v}}_t = V_{\max} \tanh(\mathbf{v}_t + \mathbf{W}_h \mathbf{h}_{u\to v})$ so causal context from $u$ flows into $v$. Update:

$$\mathbf{S}^{(m)}_v \leftarrow a^{(m)}_t \mathbf{S}^{(m)}_v \big(\mathbf{I} - \beta^{(m)}_t \mathbf{k}_t \mathbf{k}_t^\top\big) + \beta^{(m)}_t \tilde{\mathbf{v}}_t \mathbf{k}_t^\top$$

> ### Theorem 1 (BIBO Memory Stability Under Arbitrary Flooding)
> Assume $\|\mathbf{k}_t\|_2 = 1$, $\beta_t \in (0, 1)$, $a_t \in (0, a_{\max}]$ with $a_{\max} < 1$, and $\|\tilde{\mathbf{v}}_t\|_2 \le V_{\text{bound}} := V_{\max}\sqrt{d_v}$. Then for **every** event sequence $\{e_t\}_{t=1}^\infty$ (including adversarial high-norm inputs):
> $$\|\mathbf{S}^{(m)}_v(t)\|_F \le \max\!\left(\|\mathbf{S}^{(m)}_v(0)\|_F,\ \frac{V_{\text{bound}}}{1 - a_{\max}}\right) < \infty$$
> **Proof:** Let $\mathbf{P}_t = \mathbf{I} - \beta_t \mathbf{k}_t \mathbf{k}_t^\top$. Since $\mathbf{P}_t$ is symmetric with eigenvalues $\{1,\dots,1, 1-\beta_t\} \subset (0, 1]$, its spectral norm satisfies $\|\mathbf{P}_t\|_2 = 1$. Thus:
> $$\|\mathbf{S}_t\|_F \le a_t \|\mathbf{S}_{t-1}\|_F \|\mathbf{P}_t\|_2 + \beta_t \|\tilde{\mathbf{v}}_t \mathbf{k}_t^\top\|_F \le a_{\max} \|\mathbf{S}_{t-1}\|_F + V_{\text{bound}}$$
> Unrolling the linear recurrence yields the uniform upper bound above. $\square$

*(Note: Restricting $\beta_t \in (0, 1)$ avoids the reflective eigenvalues $\in (-1, 0)$ of full Householder reflections and eliminates non-normal drift in long noisy streams. Empirically verified in [scripts/verify_phase1_math.py](../scripts/verify_phase1_math.py).)*

---

## Component 3: Monotonic Causal Taint Vector & Top-$K$ Attribution Ring-Buffer

### 3.1 Bounded Semantic Taint Vector
Each entity maintains a tiny vector $\mathbf{T}[v] \in [0, 1]^K$ ($K = 16$ semantic security classes, e.g., `ext_net`, `untrusted_content`, `low_priv`, `cred_store`, `lsass_or_key`, `persistence`, `kernel_mem`, `ai_prompt_surface`, `ai_tool_output`, `audit_log`, `encoded_payload`, `lateral_hop`, `staging_archive`, `exfil_channel`, `policy_modified`, `honeytoken`).

On edge $u \to v$ with verb $r_t$ and capability vector $\mathbf{c}_t$:

$$\mathbf{T}[v] \leftarrow \max\!\Big(\delta_{\text{slow}}(\Delta\tau_v)\mathbf{T}[v],\ \Pi(r_t, \mathbf{c}_t) \odot \mathbf{T}[u],\ \mathbf{T}_{\text{birth}}(u, v, r_t, \mathbf{c}_t)\Big)$$

where $\Pi(r_t, \mathbf{c}_t) \in \{0, 1\}^K$ is the deterministic taint-propagation mask (e.g., `exec`/`read`/`write`/`connect`/`invoke_tool` propagate relevant taint; pure read-only metadata lookups do not). $\delta_{\text{slow}}(\Delta\tau) = \exp(-\lambda_T \Delta\tau)$ has a very long half-life (e.g., 7–30 days).

> ### Proposition 2 (Anti-Mimicry Taint Preservation)
> Suppose an attacker injects $N$ arbitrary benign mimicry events on entity $v$ over short elapsed time $\Delta\tau_{\text{chaff}} \ll 1/\lambda_T$ after a tainted event set $T_j[v] = 1$. Regardless of how normal or repetitive those $N$ events are,
> $$T_j[v] \ge e^{-\lambda_T \Delta\tau_{\text{chaff}}}$$
> **Pure additive benign chaff cannot wash out causal taint lineage**—directly neutralizing the core mechanism of provenance mimicry attacks (*Goyal et al.*, *PROVNINJA*).

### 3.2 Top-$K$ Energy-Weighted Attribution Ring-Buffer (QoA by Construction)
Each entity maintains a fixed array of $K_{\text{attr}} = 8$ incoming parent pointers:
$$\{(u_i, r_i, \tau_i, \Delta T_i, \mathcal{E}_i)\}_{i=1}^{K_{\text{attr}}}$$
Whenever a new edge carries **either** new taint ($\|\mathbf{T}_{\text{new}} - \mathbf{T}_{\text{old}}\|_1 > 0$) **or** elevated anomaly energy $\mathcal{E}_t$, it replaces the lowest-priority entry (scored by $\mathcal{E}_i + \eta \|\Delta \mathbf{T}_i\|_1$). On alert, bounded BFS backtracking (depth $\le 6$, max nodes $\le 25$) extracts a crisp, deterministic causal incident subgraph in **$O(K_{\text{attr}} \cdot \text{depth})$ microseconds** — zero full-graph query!

---

## Component 4: Capability-Space JEPA with SIGReg Collapse Prevention

### 4.1 Why Latent Prediction Beats Raw Reconstruction
Instead of predicting raw next log tokens or reconstructing bytes (which wastes capacity on PIDs, ephemeral ports, and random temp paths), Aegis-CTM predicts **the abstract future latent capability state** of the entity from its current memory state and elapsed time:

- **Context latent** (online before seeing $e_t$'s outcome): $\mathbf{z}_{t^-} = f_{\text{ctx}}(\mathbf{o}_{t^-}, \mathbf{T}[v], \text{role}(v)) \in \mathbb{R}^d$
- **Target latent** (stop-gradient / EMA target encoder on observed transition $e_t$): $\mathbf{y}_t = \operatorname{sg}\!\big(f_{\text{tgt}}(\mathbf{x}_t, \mathbf{c}_t, \mathbf{h}_{u\to v}, \mathbf{T}_{\text{post}}[v])\big) \in \mathbb{R}^d$
- **Predictor**: $\hat{\mathbf{y}}_t = p_\psi\big(\mathbf{z}_{t^-}, \text{type}(u), \text{type}(v), \phi(\Delta\tau_v)\big) \in \mathbb{R}^d$

*(Notice the predictor does **not** receive the attacker's payload vector $\mathbf{s}_t$ or destination address — preventing trivial shortcut cheating!)*

### 4.2 Training Objective (Zero Labels Required for Pretraining)
$$\mathcal{L} = \underbrace{\mathbb{E}\big[\|\hat{\mathbf{y}}_t - \mathbf{y}_t\|_2^2\big]}_{\text{latent prediction invariance}} + \lambda_{\text{sig}}\ \underbrace{\mathcal{L}_{\text{SIGReg}}(\mathbf{Z})}_{\text{isotropic Gaussian collapse guard}}$$

where $\mathcal{L}_{\text{SIGReg}}$ (*LeJEPA*, 2025–2026) samples $M$ random unit directions $\mathbf{w}_m \sim \mathcal{S}^{d-1}$, projects batch embeddings $p_{i,m} = \mathbf{w}_m^\top \mathbf{z}_i$, and matches the empirical characteristic function to a standard 1D Gaussian $e^{-\xi^2/2}$ via Epps-Pulley weighting:

$$\mathcal{L}_{\text{SIGReg}}(\mathbf{Z}) = \frac{1}{M}\sum_{m=1}^M \int_{\mathbb{R}} \left|\frac{1}{N}\sum_{i=1}^N e^{i\xi p_{i,m}} - e^{-\xi^2/2}\right|^2 w(\xi)\,d\xi$$

Single trade-off hyperparameter $\lambda_{\text{sig}}$ (eliminates fragile multi-weight tuning of VICReg). We monitor **effective rank** $\operatorname{erank}(\mathbf{Z}) = \exp(-\sum_k \tilde{\sigma}_k \log \tilde{\sigma}_k)$ continuously during training to catch any dimensional collapse immediately.

### 4.3 Multi-Scale Anomaly Energy
At inference, the raw conformity/anomaly score combines latent surprise across event/entity/taint levels:

$$\mathcal{E}(e_t) = \|\hat{\mathbf{y}}_t - \mathbf{y}_t\|_2^2 + \gamma_{\text{rate}}\,\mathcal{R}_{\text{burst}}(v, \tau_t) + \gamma_{\text{taint}}\,\text{ChainRisk}(\mathbf{T}[v], \mathbf{c}_t)$$

*(In Phase 2 ablation A4 vs A5, we verify empirically whether $\mathcal{R}_{\text{burst}}$ and $\text{ChainRisk}$ improve Recall@FPR$\le 10^{-4}$ over pure latent prediction $\|\hat{\mathbf{y}}_t - \mathbf{y}_t\|_2^2$!)*

---

## Component 5: Symbolic Invariant Firewall + Trimmed Conformal Alert Gate

### 5.1 Auditable Symbolic Invariant Firewall (ATT&CK / D3FEND)
A deterministic, version-controlled rule lattice (initialized in [aegis_ctm/invariants.py](../aegis_ctm/invariants.py)) evaluates every event's capability coordinates $\mathbf{c}_t$ and taint vector $\mathbf{T}[v]$:
1. **Immutable safety floor:** High-severity physical violations (e.g., `audit_tamper`, `untrusted_ext -> mem_inject -> cred_store -> egress`) always escalate regardless of neural score or drift.
2. **Adaptation firewall:** Any event with (a) non-empty invariant hit, (b) untrusted taint above threshold, or (c) $\mathcal{E}(e_t) > q_{\text{guard}}$ is **strictly blocked from entering the calibration buffer $\mathcal{C}$ or online baseline updates**.

### 5.2 Trimmed-Quantile Adaptive Conformal Gate
Standard split conformal calibration collapses under upper-tail contamination fraction $\epsilon$: the effective operating level drifts to $\min(\frac{1-\alpha}{1-\epsilon}, 1)$, hitting recall collapse as soon as $\epsilon = \alpha$.

Aegis-CTM applies the **robust trimmed-quantile calibration rule** (*ICML/OpenReview 2025–2026*): given sorted guarded benign calibration scores $\mathcal{C} = \{s_{(1)} \le \dots \le s_{(n)}\}$, nominal FPR budget $\alpha$, and assumed worst-case residual contamination bound $\epsilon$:
- Adjusted level: $\alpha' = \alpha(1 + 2\epsilon)$
- Trim the top $\lceil \epsilon n \rceil$ tail outliers before selecting the quantile, bounding upward operating-level drift to **$O(\alpha \epsilon^2)$** rather than $O(\epsilon)$!

*(Note: exact empirical behavior under $\epsilon \in \{0, 0.005, 0.01, 0.05, 0.10\}$ is verified in [scripts/verify_phase1_math.py](../scripts/verify_phase1_math.py)!)*

### 5.3 Three-Way Operational Decision
- **`AUTO_CLOSE`** ($p > \alpha_{\text{low}}$): quiet within guaranteed FPR budget.
- **`DEFER_ENRICH`** ($\alpha_{\text{high}} < p \le \alpha_{\text{low}}$): emit compact top-$K$ causal subgraph + ATT&CK/D3FEND tags to SOC queue (or optional Tier-2 SecLM explainer).
- **`CONTAIN_RECOMMEND`** ($p \le \alpha_{\text{high}}$ *or* critical invariant hit): immediate high-confidence alert with D3FEND countermeasure proposal (human-in-the-loop tiered autonomy).

---

## Theorem 3: Per-Event Time & Memory Complexity

| Operation | Per-Event Time | Memory Footprint |
| :--- | :---: | :---: |
| Event lifting | $O(L_{\text{cap}} + d_s)$, $L_{\text{cap}} \le 512$ | $O(1)$ |
| Hash lookup + CfC + Delta-rule update | $O(d_v d_k)$ | $O(B \cdot d_v d_k)$ |
| Taint propagation + top-$K$ ring buffer | $O(K + K_{\text{attr}})$ | $O(B \cdot (K + K_{\text{attr}}))$ |
| JEPA latent prediction + energy | $O(d^2)$ (2-layer tiny MLP) | $O(d^2)$ |
| Symbolic firewall + conformal lookup | $O(|\mathcal{I}| + \log n)$ | $O(n)$ sorted buffer |
| **Total amortized** | **$O(1)$ in stream length $T$** | **Strictly bounded, zero graph growth!** |

---

## Dual-Mode Operation: Purple Team Mode

Because all neural components are differentiable and all symbolic invariants are inspectable:
1. **Blind-Spot Auditor:** Scans telemetry coverage statistics across $(r_t, \mathbf{c}_t)$ pairs to report missing visibility along critical kill-chain edges.
2. **Counterfactual Evasion-Margin Tester:** Perturbs benign replay sequences with simulated timing jitter ($\Delta\tau$ scaling), additive benign chaff, or path splitting to measure the exact margin $\Delta_{\text{evade}}$ before an alert drops below threshold.
3. **Adversary-Emulation Scorer:** Computes event-level and campaign-level MTTD, Recall@FPR$\le 10^{-4}$, and node-level QoA precision/recall on authorized red-team replay datasets.

---

## Honest Open Questions to Resolve in Phase 2–3

1. **Diagonal vs. low-rank vs. full $d_v \times d_k$ matrix** for $\mathbf{S}^{(m)}_u$ — does a full matrix actually beat a vector/diagonal state on multi-step attacks, or does Bilot's simplicity rule prune it?
2. **SIGReg vs. VICReg vs. EMA-only** on structured security embeddings with small micro-batches.
3. **Pure taint + fast/slow scalar counters vs. neural delta memory** — explicitly tested in Ablation A2 $\to$ A3 $\to$ A4!
4. **Optimal $\epsilon$ contamination parameter** for trimmed conformal under non-stationary host drift (holiday weekends, patch Tuesdays!).
5. **Cross-OS transfer gap** between Linux (`auditd`/eBPF), Windows (`Sysmon`/ETW), and cloud (`CloudTrail`/K8s/MCP).
