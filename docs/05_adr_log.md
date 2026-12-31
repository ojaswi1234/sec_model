# 05 — Architecture Decision Records (ADRs)

Concise records of major architectural choices and rejected alternatives during Phase 1.

---

### ADR-001: Exclude LLMs / Transformers from the Tier-1 Inline Hot Path
- **Decision:** Keep Tier-1 strictly non-LLM and $O(1)$ per event. Reserve SecLLMs (*Primus / SecLM*) strictly for optional Tier-2 deferred triage on $<0.1\%$ of ambiguous alerts.
- **Why:** Inline LLM/Transformer telemetry scanning suffers from $O(N^2)$ cost, multi-GB GPU requirements, loss of continuous $\Delta t$, hallucination without FPR guarantees, and direct prompt-injection exposure inside attacker-controlled logs.

### ADR-002: Entity-Indexed Associative Memory Over Full Provenance GNNs (and Defer Hyperbolic GNNs)
- **Decision:** Use a bounded two-tier hash table of per-entity Delta-CfC states coupled by directed edge reads + top-$K$ attribution ring-buffers instead of runtime $k$-hop GNN message passing or hyperbolic Riemannian embeddings.
- **Why:** Provenance GNNs suffer unbounded memory growth, heavy latency, and unnecessary complexity (*Bilot et al., USENIX Security*). Hyperbolic geometry requires Riemannian optimization and adds instability risk; defer until Phase 3 proves Euclidean bounded state fails on hierarchy depth.

### ADR-003: Entity Isolation Over Global 1D Mamba / SSM Sequence Mixing
- **Decision:** Never flatten all host/user/process events into a single 1D SSM hidden state.
- **Why:** Global 1D sequences allow an adversary to flood benign noise on unrelated processes/hosts to overwrite rare attack cues, and cannot retain exact long-horizon entity bindings cleanly.

### ADR-004: Contractive Delta-Rule ($\beta_t \in (0, 1)$) Over Full Householder Reflection ($\beta_t \in (0, 2)$)
- **Decision:** Restrict write strength $\beta_t \in (0, 1)$ with unit-normalized keys $\|\mathbf{k}_t\|_2 = 1$, bounded values $\|\mathbf{v}_t\|_2 \le V_{\text{bound}}$, and continuous-time decay $a_t \le a_{\max} < 1$.
- **Why:** Guarantees symmetric non-expansive projection eigenvalues in $(0, 1]$ and yields a closed-form **BIBO stability theorem (Theorem 1)** against arbitrary adversarial flooding and long-horizon non-normal state drift (*Stable Gated DeltaNet-2* lesson).

### ADR-005: Capability-Space JEPA + SIGReg Over Reconstruction AE / Next-Token NLL / 3-Term VICReg
- **Decision:** Predict future abstract *latent capability state* instead of raw bytes/tokens, regularized by **SIGReg** (LeJEPA, 1 hyperparameter). Compare directly against reconstruction AE and VICReg in Ablation A4.
- **Why:** Raw reconstruction wastes model capacity modeling benign high-entropy noise (PIDs, UUIDs, ephemeral ports). SIGReg constrains all statistical moments via characteristic-function matching with only one weight hyperparameter vs. VICReg's three.

### ADR-006: Symbolic Invariant Firewall + Trimmed-Quantile Conformal Calibration Over Ad-Hoc F1 Thresholding
- **Decision:** Wrap the neural energy score in an auditable ATT&CK/D3FEND invariant firewall and a trimmed-quantile conformal gate ($\alpha' = \alpha(1+2\epsilon)$) outputting 3-way deferral decisions.
- **Why:** Solves the base-rate fallacy with finite-sample FPR guarantees, prevents calibration poisoning collapse at $\epsilon = \alpha$, guarantees an un-poisonable safety floor, and gives Blue Teams actionable, explainable alerts.

### ADR-007: Severity-Adaptive Elastic Defense (`S0`–`S4`) Over Fixed-Compute / Fixed-Sensitivity Detection
- **Decision:** Drive six coupled runtime axes (compute depth, memory decay ceiling, attribution buffer size, active sensor demand, neighborhood-scoped conformal $\alpha$, and baseline adaptation freeze) from a continuous, asset-weighted, hysteresis-damped severity field $\Sigma(v, t)$.
- **Why:** Fixed models waste 99% of compute on ambient noise while starving active incidents of forensic retention, anticipatory rollout, and poisoning freeze. Asymmetric cool-down defeats sleep-to-reset evasion; per-second deep-compute budget caps + probe ceilings defeat severity-fatigue alert-storm DoS; scoping $\alpha(\Sigma)$ to tainted neighborhoods avoids fleet-wide false-alarm floods.

### ADR-008: Unified 9-Domain Capability Manifold with Epistemic Blind-Spot & Dual-Clock Tracking
- **Decision:** Extend the canonical event schema across OS, encrypted network, IAM, cloud/API, AI/MCP, OT/IoT/mobile, CI/CD, insider/LOTL, and cross-modal social/financial domains; add `observability_confidence`, `ingest_time` (dual-clock), and target-entity swarm fan-in tracking.
- **Why:** Real campaigns cross silos seamlessly; missing telemetry must never be mistaken for "all clear"; distributed low-volume swarms bypass pure per-source tracking; backdated/replayed timestamps bypass naive continuous-time decay.
