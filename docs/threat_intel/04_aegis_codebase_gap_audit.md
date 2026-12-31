# Aegis-CTM Principal Code & Security Architecture Audit (`04_aegis_codebase_gap_audit.md`)

> **Scope:** Full line-by-line audit of `aegis_ctm/` (`schema.py`, `invariants.py`, `memory.py`, `severity.py`, `conformal.py`, `engine.py`, `converters.py`, `purple.py`, `synthetic.py`, `torch_model.py`), `scripts/train_aegis_ctm.py`, `scripts/eval_purple_suite.py`, and `configs/aegis_tiers.json`.  
> **Mode:** Read-only code audit + empirical zero-dependency repro checks (no code modified; `torch` not installed locally — `torch_model.py` findings verified analytically and via IEEE-754 `fp16`/`bf16` rounding checks).  
> **Severity Legend:** **P0** = Broken security invariant / guaranteed false-negative or false-positive collapse / invalid ML training objective; **P1** = Major architectural bug, DoS/OOM vector, or severe real-world dataset failure; **P2** = Significant parity gap, scaling bottleneck, or modeling omission; **P3** = Hardening / hygiene / cleanup.

---

## Executive Summary (Top Findings)

| ID | Sev | Location | Finding |
| :--- | :---: | :--- | :--- |
| **AUD-01** | **P0** | [torch_model.py:245-253, 271-278](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L245-L278) | `tgt_head` is frozen random and never EMA-synced (`p.data.mul_(1.0)` no-op); incompatible shape with `ctx_head`. |
| **AUD-02** | **P0** | [torch_model.py:207-210, 291-345](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L291-L345) | Target/input leakage at step `t`: `q(x_t)` and `batch["taint"][:, t]` (including `birth_taint` of event `t`) leak `cap[t]/shape[t]/verb[t]` directly into `z_seq[t]` and `predictor` to predict `y_seq[t]`. |
| **AUD-03** | **P0** | [torch_model.py:348-352, 385](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L348-L352) | `SIGRegLoss` & `erank_ratio` only regularize/monitor `z_seq`, **not** `x_seq`/`y_seq` — allows full target-encoder collapse while `erank/d` stays healthy. |
| **AUD-04** | **P0** | [memory.py:252-265](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L252-L265) | `birth_taint` is applied only to `dst`, never to the acting `src`. Real-world `proc_A -> lsass` then `proc_A -> evil_ip` leaves `src_taint[CRED_STORE]=0.0`, so **INV-004 never fires**. |
| **AUD-05** | **P0** | [memory.py:43-54](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L43-L54), [invariants.py:143](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/invariants.py#L143), [engine.py:137,155-158](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L137-L158) | Over-broad taint (`LOW_PRIV`, `EXT_NET`, `AI_PROMPT_SURFACE`, `AI_TOOL_OUTPUT`, `EXFIL_CHANNEL`) treated as sensitive taint: **on non-bipartite benign traffic, 299/300 (99.7%) calibration updates are rejected and 100% of entities pin into `_risk_shard`**. Hidden in `synthetic.py` only because it generates a bipartite graph (`1000+` -> `2000+`). |
| **AUD-06** | **P0** | [severity.py:292,295](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L292-L295) | Clock-rollback hysteresis wipeout: `last_time = timestamp` (not `max(...)`). A single backdated `t=0` event resets `S3_HIGH (0.700)` to **`0.000000 (S0_AMBIENT)`** on the very next real-time event. |
| **AUD-07** | **P0** | [converters.py:204,256-257,342-343](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/converters.py#L256-L257) | Graph disconnection bugs: OTRF salts hashes with `|src|` vs `|dst|` (`MATCH=False`) and drops `Image`/`QueryName` into `host`; BETH salts `|p|` vs `|t|{pid}|{ename}` shattering process lineage. |
| **AUD-08** | **P0** | [torch_model.py:41-42,217-222](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L217-L222) | Under AMP, `a_max_slow=0.9999/0.99995/0.99999` and `1-1e-4` **round to exact `1.0`** in both `bf16` and `fp16` (and `0.999` rounds to `1.0` in `bf16`), **breaking Theorem 1 contractivity**. |
| **AUD-09** | **P1** | [severity.py:183,200](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L183-L200) | `SeverityAdaptiveController._states` and `recent_sources` are **unbounded** dicts/sets — PID-spray / IP-spoofing DoS causes OOM despite bounded `BoundedEntityMemory`. |
| **AUD-10** | **P1** | [converters.py:376,380,385,388](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/converters.py#L376-L388) | NetFlow `ts = idx * clamp(dur, 0.001, 1.0)` oscillates backward on every short flow; RFC1918 check misses `172.17.`–`172.31.` and IPv6. |
| **AUD-11** | **P1** | [engine.py:109-111](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L109-L111), [memory.py:229-236](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L229-L236) | `engine.py` caps `attr_ring_k` at 32 (missing S4's 128) and mismatches `policy_for_tier`; `memory.py._project_event` completely drops `cap[12..15]` from `k_raw`, `cap[5,8,11,14]` and **all odd `shape` indices (including `entropy` & `ratio` & `is_dns`)** from `v_raw`! |
| **AUD-12** | **P1** | [conformal.py:46-52,60-80](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/conformal.py#L46-L80) | O(n) `pop(0)` + `bisect.insort` bottleneck at `fleet` (`n=200,000`); `p_value` inconsistent with `trimmed_threshold`; `alpha_mult=40.0` at `S4` pushes `alpha_prime` to **0.416–0.480** (42–48% benign alert rate!). |
| **AUD-13** | **P1** | [train_aegis_ctm.py:160,183-186,317-327](file:///data/data/com.termux/files/home/ml_sec_model/scripts/train_aegis_ctm.py#L160-L186) | `--entity-grouped` silently drops all entities with `< seq_len` (often 100% of attack chains!); ignores `d_cap/d_shape/taint_bits` in `aegis_tiers.json`; feeds stateless `birth_taint` instead of propagated taint. |

---

## 1. Schema Capacity, Hardcoded Magic Numbers & `aegis_tiers.json` Mismatches

### 1.1 Hardcoded Enum & Vector Dimensions (P1/P2)
- **[schema.py:14-64, 101-112, 126-164](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/schema.py#L14-L164):** Fixed sizes: `EntityType=10`, `Verb=16`, `TaintBit=16`, `Domain=9`, `CapabilityCoords=16`. Missing common cyber concepts:
  - Entities: `CONTAINER`, `POD`, `CLOUD_RESOURCE`, `API_KEY`, `PIPE`, `WEBHOOK`, `DRIVER`.
  - Verbs: `RENAME`, `CHMOD`/`CHOWN`, `CREATE_USER`, `GRANT_PRIV`, `ARCHIVE`, `LOAD_DRIVER`, `BIND`.
  - Taint bits: `CONTAINER_ESCAPE`, `SCRIPT_INTERPRETER`, `VOLUME_SPIKE`, `AUTH_FAIL_BURST`, `NEW_REMOTE_ASN`.
  - Capability fields: `auth_success` / `is_failed_auth`, `bytes_ratio` / `is_mass_read_write`, `is_timestomped`, `is_unsigned_binary`.
- **[configs/aegis_tiers.json:9-15, 29-35, 49-55](file:///data/data/com.termux/files/home/ml_sec_model/configs/aegis_tiers.json#L9-L55) vs Code (P1):**
  - `aegis_tiers.json` defines `base: (d_cap=24, d_shape=32, taint_bits=24)` and `fleet: (d_cap=32, d_shape=64, taint_bits=32)`, **but `train_aegis_ctm.py:317-327` completely ignores those keys** (plus `entity_slots_total`, `risk_shard_ratio`, `attr_ring_k`, `calibration_buffer_n`, `v_max`). Passing them would crash `EventEncoder` immediately because `train_aegis_ctm.py:183-186` hardcodes 16-element lists/taint.
- **Parameter Budgets wildly misstated in `configs/aegis_tiers.json:22,42,62` (P3):**

| Tier | `approx_param_budget` in JSON | Actual `AegisCTMTorch` params (16/16/16) | Actual params (tier dims) |
| :--- | ---: | ---: | ---: |
| `micro` (`d_model=32, d_key/val=12`) | `95,000` | `19,510` | `19,510` |
| `base` (`d_model=96, d_key/val=12`) | `3,200,000` | `84,374` | `95,174` |
| `fleet` (`d_model=256, d_key/val=16`) | `38,000,000` | `391,638` | `459,334` |

### 1.2 What Breaks If You Expand `d_cap`, `taint_bits`, `n_verbs`, `n_entity_types`, `n_domains`
1. **[memory.py:228](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L228):** `verb_oh = (int(event.verb) + 1) / 17.0` hardcodes `n_verbs + 1`. Expanding `Verb` past 16 wraps `sin`/`cos` phase. Must use `len(Verb) + 1`.
2. **[memory.py:35](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L35):** `birth_taint(..., taint_bits: int = 16)` throws `IndexError` if called with `taint_bits < len(TaintBit)`. No validation.
3. **[memory.py:229-236](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L229-L236):** Modulo indexing `c[i % len(c)]` and `c[(i*3+1) % len(c)]` already drops critical features at default `d_key=12, d_val=12` (verified empirically):
   - `d_key=12, d_val=12`:
     - `k_raw` **never sees** `cap[12..15]` (`is_honeytoken`, `is_new_destination`, `is_elevated_exec`, `is_encoded_or_packed`) or `shape[12..15]` (`flags`, `max_tok`, `tok_cnt`, `non_ascii`).
     - `v_raw` **never sees** `cap[5,8,11,14]` (`is_ingress`, `touches_persistence`, `is_ai_tool_boundary`, `is_elevated_exec`) or **ANY odd `shape` index** `[1,3,5,7,9,11,13,15]` (including **`entropy`**, NetFlow `ratio`, and NetFlow `is_dns`!).
   - Even at `d_key=16, d_val=16`, `(i * 2) % 16` still misses ALL odd `shape` indices `[1,3,5,7,9,11,13,15]`! Expanding `d_cap`/`d_shape` to 24/32/64 makes this blind spot catastrophic.
4. **[torch_model.py:30-35](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L30-L35):** Hardcoded `n_verbs=16, n_entity_types=10, n_domains=9, d_cap=16, d_shape=16, d_taint=16` instead of deriving from `len(Verb)` etc. Expanding any enum causes `IndexError: index out of range in self` inside `nn.Embedding`. Also defaults `d_key=16, d_val=16` vs `memory.py:124-125` default `12, 12`.
5. **[engine.py:28-30, 51-54](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L28-L54):** Indexes `taint[int(TaintBit.*)]` without bounds checks (unlike `invariants.py:26-27`).
6. **[converters.py:40-77, 125-142, 398](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/converters.py#L125-L142):** `event_to_dict` manually enumerates all 16 `CapabilityCoords` fields instead of `dataclasses.fields(CapabilityCoords)`; `extract_shape_features` hardcodes 16 floats; `convert_netflow_csv` pads `*[0.0] * 10`.
7. **Unused schema fields across the whole stack (P2):**
   - `EntityRef.role_id` ([schema.py:121](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/schema.py#L121)) is populated and serialized everywhere, **but never read** by `memory.py`, `engine.py`, `invariants.py`, `severity.py`, or `torch_model.py`.
   - `EntityRef.criticality` on `src`, `observability_confidence`, and `clock_skew_sec` are never fed into `torch_model.py`.
8. **[synthetic.py:48-58, 121-168](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/synthetic.py#L48-L58):** Only generates **7 of 9 domains** — `INSIDER_LOTL` and `SOCIAL_FINANCIAL` are completely absent (`coverage_ratio = 0.7778`).

---

## 2. `memory.py` Audit

### 2.1 P0 — `birth_taint` Never Taints the Acting `src` Entity
- **[memory.py:252-265](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L252-L265):** `new_dst[i] = max(old_dst[i] * d_dst, prop_val, born[i])`, while `src.taint = src_decayed`.
- **Empirical repro (real OS telemetry pattern):**
  - Event 1: `proc_A (111) -> lsass (222)` (`ACCESS_CRED`, `touches_cred=1.0`, `touches_kernel_or_mem=1.0`)
  - Event 2: `proc_A (111) -> evil_ip (333)` (`EXFIL`, `is_egress=1.0`)
  - Result: **`ev1_hits=[]`, `ev2_hits=[]`, `src_taint[CRED_STORE]=0.00`, `dst_lsass_cred=1.00`.**
- Why `synthetic.py` hid it: [synthetic.py:124-131](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/synthetic.py#L124-L131) artificially chained `base -> base+1 -> base+2 -> base+3 -> base+4`, making the `CREDENTIAL` entity itself become the `src` of the next hop! On real Sysmon/BETH/CloudTrail graphs, the attacker process is `src` on both calls, so **`INV-002` (post-honeytoken), `INV-004` (cred->egress), and `INV-006` (AI->policy) all suffer massive false negatives.**
- **Fix:** Split `birth_taint` into `dst`-taint bits (e.g., `EXT_NET`, `UNTRUSTED_CONTENT`, `LOW_PRIV`, `ENCODED_PAYLOAD`) vs bidirectional/actor-acquires bits on `src` (when `src` reads/accesses `CRED_STORE`, `MEM_OR_LSASS`, `HONEYTOKEN`, `AUDIT_LOG`, `AI_TOOL_OUTPUT`!).

### 2.2 P0 — Over-Broad "Sensitive Taint" Pins All Benign Entities & Starves Conformal Calibration
- **[memory.py:43-54](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L43-L54):** Normal benign activity sets `LOW_PRIV=1.0` (`priv_src < 0.3`), `EXT_NET=1.0` (`is_ingress`), `EXFIL_CHANNEL=1.0` (`is_egress`), `AI_PROMPT_SURFACE=1.0` (any `AI_AGENT`), and `AI_TOOL_OUTPUT=1.0` (any `INVOKE_TOOL` or `TOOL_MCP`).
- **[engine.py:137, 155-158](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L137-L158):** `has_sens_taint = any(t >= 0.25 for t in src_taint) or any(t >= 0.25 for t in dst_taint)` checks **all 16 bits** indiscriminately, then pins both `src` and `dst` into `_risk_shard`!
- **[invariants.py:143](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/invariants.py#L143):** `if any(t >= 0.5 for t in src_taint): return True` blocks baseline/calibration updates for **any** of those 16 bits!
- **Empirical repro:**
  - On `synthetic.py` benign calib (`n=500`): `low_priv=29.8%`, `ai_mcp=15.8%`, `either=40.2%`. After 500 purely benign events: **`risk_shard=127, gen_shard=1` (99.2% pinned!)**. `rejected=0` only because `synthetic.py` is bipartite (`1000+` never appears as `dst`).
  - On a realistic non-bipartite 300-event benign low-priv stream: **`conformal_len=1, rejected=299, risk_shard=10, gen_shard=0` (99.7% rejected, 100% pinned!)**.
  - On NetFlow (`converters.py:387-388`), every normal HTTPS connection sets `is_egress=1.0` or `is_ingress=1.0`, starving calibration permanently (`min_warmup` never reached -> `thr=inf`, `p_value=1.0`).
- **Fix:** Partition `TaintBit` into `CONTEXT_BITS` (informational, e.g., `LOW_PRIV`, `EXT_NET`, `AI_PROMPT_SURFACE`, `EXFIL_CHANNEL`) vs `HIGH_RISK_BITS` (`CRED_STORE`, `MEM_OR_LSASS`, `HONEYTOKEN`, `AUDIT_LOG`, `KERNEL_MEM`, `POLICY_MODIFIED`, `ENCODED_PAYLOAD`, `LATERAL_HOP`, `STAGING_ARCHIVE`) for pinning and baseline-freeze logic.

### 2.3 P1 — `taint_delta` Compared Against Undecayed `old_dst` & 14-Day Global Propagation
- **[memory.py:261-262](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L261-L262):** `val` is computed with `old_dst[i] * d_dst`, then `taint_delta += val - old_dst[i]` compares against **undecayed** `old_dst[i]`. Minor drift when `d_dst < 1`, understating refreshed taint.
- **[memory.py:70-85, 128](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L70-L85):** 12/16 verbs propagate via `max()` with a **14-day half-life** (`14 * 86400`). No distinction between strong taint transfer (`EXEC`, `INJECT`, `EXFIL`) and weak/read-only transfer (`READ`, `CONNECT`, `AUTH`). Combined with `AUD-05`, taint monotonically floods the entire graph.

### 2.4 P1 — `_risk_shard` Eviction Is LRU, Not Risk-Priority
- **[memory.py:181-195](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L181-L195):** Once `_risk_shard` fills (which happens immediately due to `AUD-05`), `self._risk_shard.popitem(last=False)` evicts the **least recently used** pinned entity — so a noisy flood of `LOW_PRIV`/`EXT_NET` events directly **evicts an idle `S4_CRITICAL` / `HONEYTOKEN` entity**!
- **No eviction callback:** Dropping a slot from `BoundedEntityMemory` leaves its entry orphaned in `SeverityAdaptiveController._states` forever.

### 2.5 P1 — `_delta_step` Duplicate Work, Dead `s_slow`, Cold-Start Spike, Overflow Risk
- **[memory.py:303-314](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L303-L314):** Computes `prev_pred_err`/`surprise` manually, then discards the identical return value of `_delta_step()` on lines 313-314 (2× redundant inner loop!).
- **Dead `s_slow`:** `dst.s_slow` is allocated and updated on every event (`153, 314`), **but NEVER read** anywhere in `memory.py`, `engine.py`, `invariants.py`, or `severity.py`.
- **Cold-start false-positive spike:** A new entity initializes `s_fast = 0`, so its very first benign event has `surprise = ||v_vec||_2` (often `1.5–2.5`), frequently exceeding `guard_threshold=2.0` ([engine.py:94](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L94)) and rejecting calibration! Should either warm-initialize from a role prior or dampen/mask `event_count == 0` surprise.
- **BIBO bound scale:** At `a_max_slow = 0.99999`, steady-state norm bound `||v||_2 / (1 - a_max)` reaches `sqrt(16) * 1.0 * 1e5 = 4e5` (exceeds `fp16` max `65,504`).

### 2.6 P2 — `_update_attr_ring` Starvation, O(K log K) Sort, Missing `energy_hint` & Weak `suggest_minimal_cut`
- **[memory.py:268-274](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L268-L274):** Sorts the entire `attr_ring` on every append (`O(K log K)` instead of `heapq` `O(log K)`).
- **No `(src_hash, verb)` deduplication:** K repeated high-surprise loop edges from one noisy child crowd out the **initial compromise / root-cause edge**.
- **`energy_hint` always `0.0`:** [engine.py:114-119](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L114-L119) calls `memory.update()` before computing `energy` or `hits`, so low-surprise `AUDIT_TAMPER` / `INV` edges get zero priority boost in `attr_ring`.
- **[memory.py:371-375](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L371-L375):** `backtrack_subgraph` appends edges even to already-visited nodes (duplicate/cyclic edges).
- **[memory.py:379-389](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L379-L389):** `suggest_minimal_cut` simply sums `edge.priority` per `src_hash` — will recommend **killing shared high-fan-out parents like `systemd`, `svchost.exe`, or `explorer.exe`** instead of computing true taint-gated cut/root centrality.

### 2.7 P2 — `stages_seen` & `host_churn_rate` Bugs
- **[memory.py:337-347](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L337-L347):** `stages_seen` is tracked **only on `dst`** and never propagated from `src` (so multi-hop chains have `len(stages_seen) == 1` per node!) and **never expires** (long-lived benign daemons like `sshd`/`nginx`/`chrome` permanently saturate `stage_bonus = 0.40`). Misses persistence, audit tamper, staging, and AI abuse stages.
- **[memory.py:196-200](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/memory.py#L196-L200):** `host_churn_rate` does an **`O(N)` scan over `deque(maxlen=4096)` on every single event**, is global rather than per-host/tenant, has no upper bound `ts <= now` (counts future-dated events), saturates flat at `409.6/s`, counts ephemeral `dst` sockets/files, and **injects global `churn_e` into every unrelated benign event's `energy`** ([engine.py:127](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L127))!
- **RAM overhead (P2):** Nested Python `list[list[float]]` for `s_fast`/`s_slow` vastly exceeds `aegis_tiers.json`'s `max_ram_mb` budgets at `base` (64 MB) and `fleet` (512 MB). Use `array('f')` or contiguous NumPy buffers.
- **Minor (P3):** `get()` (`158-161`) doesn't update LRU order; `slot.role_id` never updated if initially `0`.

---

## 3. `severity.py` Audit

### 3.1 P0 — Clock Rollback Instantly Wipes Out `S4_CRITICAL` Hysteresis
- **[severity.py:292, 295](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L292-L295):**
  ```python
  dst_state.last_time = timestamp
  src_state.last_time = timestamp
  ```
- `_decay()` clamps negative `dt` to `0.0` on the backdated event itself, **but line 292 unconditionally overwrites `last_time` backward!**
- **Verified empirical repro:** `S3_HIGH (0.7000)` at `t=1_700_000_000` → single backdated event at `t=0.0` → next normal event at `t=1_700_000_001` computes `dt = 1.7e9 s` → **`sigma = 0.000000 (S0_AMBIENT)`**!
- **Real trigger:** Even non-adversarial out-of-order logs, `converters.py:201` unparseable timestamps (`fallback_ts=0.0`), or `converters.py:376` NetFlow timestamps trigger this continuously.
- **Fix:** `dst_state.last_time = max(dst_state.last_time, timestamp)` and same for `src_state`. Also guard `fanin_window_start` (`197`) against `now < state.fanin_window_start`.

### 3.2 P1 — Unbounded `_states` & `recent_sources` (OOM DoS Vector)
- **[severity.py:183, 239-240](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L183-L240):** `self._states` has **no size cap and no eviction**, and `state.recent_sources` (`153, 200`) is an **unbounded `Set[int]`**.
- A spoofed-IP DDoS or PID-spray attack exhausts RAM even though `BoundedEntityMemory` is capped!
- **Fix:** Bound `_states` via LRU + risk-priority eviction (or share slot lifecycle with `BoundedEntityMemory`) and cap `recent_sources` using a HyperLogLog / bounded ring set.

### 3.3 P2 — Hysteresis, `peak_sigma`, Swarm & Budget Edge Cases
- **When `candidate < dst_sigma_prev` ([severity.py:286-289](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L286-L289)):** `_decay()` **did** run cleanly before the `else` branch, so `new_sigma = dst_sigma_prev` holds the decayed value cleanly (good). However:
  - Piecewise decay uses the **starting tier's** half-life across the entire `dt` interval (jumping discontinuously across thresholds during long sleeps, though biased conservative).
  - Severity 1 (`0.35`) and 2 (`0.55`) invariant floors pass through `alpha_up=0.70` damping (`0.7 * 0.55 = 0.385`), keeping a fresh `sev=2` hit in `S1_WATCH` instead of `S2_ELEVATED`!
  - **`peak_sigma` ([severity.py:152, 293](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L152-L293)):** Dead field — never read, decayed, reset, or exposed.
  - **No analyst reset API**, despite comment at line `166`.
- **Swarm fan-in ([severity.py:196-205, 261-277](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L196-L205)):**
  - Tumbling window clears all sources when `now - fanin_window_start > 30.0`, allowing boundary-split evasion.
  - On high-criticality shared infra (`DNS`, `LDAP`, `proxy`, `MCP tool`, `criticality >= 1.1`), 10 normal benign clients in 30 s yield `0.70 * 1.0 * 1.2 = 0.84` (+ `stage_bonus`) -> **`S4_CRITICAL` false-positive storm!**
  - Conversely, pure internal distributed credential-stuffing (`criticality=1.0`, no trust-boundary cross) hits the `0.55` ceiling (`277`).
- **Blast-radius coupling ([severity.py:280](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L280)):** Multiplies by `has_sensitive_taint`, which per `AUD-05` is `True` for benign `LOW_PRIV`, `EXT_NET`, `EXFIL_CHANNEL`, and `AI_AGENT_MCP` traffic — spreading elevated severity across benign neighbors.
- **`_check_deep_budget` ([severity.py:207-221](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L207-L221)):** Uses `int(now)` (untrusted sensor event time, not monotonic receiver `ingest_time`) — jittered/alternating timestamps reset `_deep_used_in_bucket` every event, bypassing the DoS cap! Also `asset_criticality >= 1.2` unconditionally bypasses throttling even without symbolic hits.
- **Minor (P3):** `recommend_deception` (`57`) is never consumed anywhere in `engine.py`.

---

## 4. `conformal.py` Audit

### 4.1 P1 — O(n) Streaming Bottleneck
- **[conformal.py:46-52](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/conformal.py#L46-L52):**
  - `self._fifo.pop(0)` is `O(n)` on a Python `list` (use `collections.deque` for `O(1)`).
  - `self._sorted.pop(idx)` and `bisect.insort(self._sorted, score)` are both `O(n)` pointer shifts. At `fleet` tier (`max_buffer = 200,000`), every benign event moves ~400,000 pointers.
  - **Fix:** Chunked sorted list (`SortedList` pattern, `O(sqrt(n))` or `O(log n)` Fenwick tree / periodic sort buffer).

### 4.2 P1 — `alpha_mult = 40.0` Saturation Destroys FPR Control at `S3`/`S4`
- **[conformal.py:60-61](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/conformal.py#L60-L61) + [severity.py:123, 139](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/severity.py#L123-L139):** Verified values:

| Tier | `alpha_mult` | `alpha` | `eps` | `eff_alpha` | `alpha_prime` | Quantile `q = 1 - alpha_prime` | Effective Benign FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `S2` | `5.0` | `0.01` | `0.02` | `0.050` | `0.052` | `0.948` | `5.2%` |
| `S3` | `15.0` | `0.01` | `0.02` | `0.150` | `0.156` | `0.844` | **`15.6%`** |
| `S3` | `15.0` | `0.01` | `0.10` | `0.150` | `0.180` | `0.820` | **`18.0%`** |
| `S4` | `40.0` | `0.01` | `0.02` | `0.400` | `0.416` | `0.584` | **`41.6%` (DEFER_ENRICH)** |
| `S4` | `40.0` | `0.01` | `0.10` | `0.400` | `0.480` | `0.520` | **`48.0%` (DEFER_ENRICH)** |
| `S4` | `40.0` | `0.001` | `0.02` | `0.040` | `0.0416` | `0.9584` | **`4.2%` (CONTAIN_RECOMMEND!)** |

- If an operator sets `alpha_low = 0.02`, `S4` clips `eff_alpha` to **`0.49`** (median of benign scores!). Cap `alpha_mult` or separate `alpha_low` vs `alpha_high` multipliers so `CONTAIN_RECOMMEND` never exceeds a safe FPR ceiling (e.g., `<= 0.005–0.01`).

### 4.3 P2 — `p_value` Inconsistency, Tie Bias, Exchangeability Violation & Warmup Blindness
- **`p_value` vs `trimmed_threshold` mismatch ([conformal.py:55-80](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/conformal.py#L55-L80)):** `trimmed_threshold` multiplies `alpha` by `alpha_mult * (1 + 2 * eps)` and uses `ceil(q * usable) - 1`; `p_value` omits both `alpha_mult` and `(1 + 2 * eps)`. Thus `score >= thr_low` does **not** correspond to `p_value <= alpha_low`.
- **Tie explosion:** `decide()` uses non-strict `score >= thr_low` (`98, 100`). If benign scores cluster at a point mass (e.g., `0.0`), FPR can spike up to **100%** instead of `alpha`. Use smoothed conformal p-values or strict `>`.
- **Current-event feedback violates exchangeability:** [engine.py:140, 167-169](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L140-L169) passes `policy.conformal_alpha_mult` computed *after* updating `sigma` with the current event's `energy` — making the threshold dependent on the test score itself.
- **No validation on `eps_contamination`:** Setting `eps >= 0.5` collapses `usable <= 1`.
- **Warmup blindness:** When `n < min_warmup`, `trimmed_threshold` returns `math.inf` and `p_value` returns `1.0` with no `is_warmed_up` flag in `AlertBundle`.
- **Oracle `eps` in training eval ([train_aegis_ctm.py:494](file:///data/data/com.termux/files/home/ml_sec_model/scripts/train_aegis_ctm.py#L494)):** Hands ground-truth `args.calib_poison_eps` directly to `TrimmedConformalGate` and skips `blocks_baseline_update`.

---

## 5. `engine.py` & `purple.py` Audit

### 5.1 P1 — `prev_tier_k` / `prev_a_fast` / `prev_a_slow` Mismatch with `policy_for_tier`
- **[engine.py:109-111](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L109-L111)** duplicates `severity.py:policy_for_tier` incorrectly:
  - `prev_tier_k` caps at **`32`** — **never expands to S4's `128`**!
  - `prev_a_fast` gives `0.999` for `S1` (policy says `0.995`) and `0.9999` for `S4` (policy says `0.99999`).
  - `prev_a_slow` uses ad-hoc `0.9999 / 0.99999` not present in `ElasticPolicy`.
- **[engine.py:185](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L185):** `max_nodes=min(25, max(8, policy.attr_ring_k))` hard-caps subgraph backtracking at 25 nodes even at `S4` (`attr_ring_k=128`).
- **Fix:** Replace lines 109-111 with `prev_policy = policy_for_tier(tier_from_score(prev_sigma), prev_sigma)`.

### 5.2 P1 — `_chain_risk` Duplicates & Diverges From `invariants.py` (and Self-Amplifies on `dst_taint`)
- **[engine.py:25-43, 126](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L25-L43):**
  - Duplicates `INV-001` through `INV-005` with **missing verb checks** (`AUDIT_TAMPER`, `ACCESS_CRED`, `EXFIL`, `INJECT`), **missing `src_taint[HONEYTOKEN]`**, and **completely omits `INV-006`** (AI prompt/tool -> persistence/policy mod).
  - Passes **`dst_taint`** instead of `src_taint`! Because `birth_taint(event)` is already inside `dst_taint`, a single legitimate event with `touches_cred=1.0` + `is_egress=1.0` (e.g., OAuth/Kerberos token fetch to an external IdP) self-triggers `+2.0` chain risk even though `src` was untainted!

### 5.3 P1 — Pure-Python `engine.py` vs `torch_model.py` Parity Gaps & Integration Hooks
| Dimension | `engine.py` / `memory.py` | `torch_model.py` / `train_aegis_ctm.py` |
| :--- | :--- | :--- |
| Memory scope | Persistent per-`dst` entity across stream | Resets to zeros every `seq_len=48` window; mixes entities unless `--entity-grouped` |
| Encoder | Deterministic `sin`/`cos` projection | Learned embeddings + linear + `RMSNorm` + `SiLU` |
| Key/Query/Read | `q == k`; `s_slow` **never read** | Separate `q_proj`, `k_proj`; reads `s_fast` + `s_slow` |
| Decay / Write gate | Fixed `-0.08/-0.002 * phi`; `beta` sees `taint_delta` | Learned `tau_*`; `beta` sees `[x, surprise]` (no `taint_delta`) |
| Taint input | Propagated monotonic taint | Stateless `birth_taint(e, 16)` in `train_aegis_ctm.py:186`! |
| Anomaly energy | `delta_surprise + _chain_risk + churn_e` | `mean((y_hat - y_seq)^2)` (incompatible scale) |
| Extra features | Uses `dst.criticality`, `obs_conf`, `skew`, `churn`, `stages_seen` | None of these fed to model |
| Export bridge | None | No checkpoint-to-`AegisEngine` adapter / ONNX / TorchScript export |

- **`neural_scorer` hook ([engine.py:93, 122-123](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L93-L123)):** Signature `(event, dst_taint, delta_surprise) -> float` omits `src_taint`, `taint_delta`, `s_fast`/`s_slow`, `phi_dt`, `churn`, and `policy.compute_depth`.
- **No neural anticipatory rollout hook:** [engine.py:189](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/engine.py#L189) always calls hardcoded `_anticipatory_next_steps`, which only ever has **≤2 hardcoded strings** per branch — so `rollout_horizon=3` (`S3`) and `5` (`S4`) do nothing extra.

### 5.4 P1 — Major Modeling Gap: Zero Volume / Rate / Beacon / Fan-Out Tracking
None of `memory.py`, `engine.py`, `invariants.py`, or `severity.py` track:
1. **Low-and-slow / mass exfiltration:** No cumulative sliding-window `in_bytes`/`out_bytes` per entity or per `(src, dst)` pair, no byte-ratio baseline delta (`out/(in+out)` shift).
2. **C2 beaconing periodicity:** No inter-arrival coefficient-of-variation (CV), jitter, or FFT/autocorrelation tracking per `(src, dst)`.
3. **Fan-out / ransomware / scanning:** `severity.py` tracks **fan-in** on `dst`, **never fan-out** on `src` (unique destinations, ports, or files modified per second + rising entropy delta).
4. **Password spraying / brute force:** No `AUTH` failure ratio across unique users/hosts (`schema.py` lacks an `auth_result` field).

### 5.5 P2 — Evaluation Metric Bugs in `purple.py` & `eval_purple_suite.py`
- **[purple.py:97](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/purple.py#L97):** Hardcoded post-hoc `+10.0` boost for `h.severity >= 4` not present in `AlertBundle.energy` — inflates `PR-AUC` / `Recall@FPR` above what `energy` actually ranks.
- **[purple.py:114-116](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/purple.py#L114-L116):** `campaign_first_hit` counts attack events rather than wall-clock/stream events (ignoring intervening chaff) and averages only over *detected* campaigns (survivorship bias).
- **[purple.py:41-43](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/purple.py#L41-L43):** When `len(neg) < 1000` (e.g., `eval_purple_suite.py:108` uses `n_test_benign=400`), `target_fpr=1e-3` yields `k=0`, `thr=max(neg)`, so strict `s > thr` collapses to `0.0` on a single benign tie.
- **[eval_purple_suite.py:96](file:///data/data/com.termux/files/home/ml_sec_model/scripts/eval_purple_suite.py#L96):** Counts an OTRF attack event as flagged if `b.hits or b.policy.tier >= 2`, even when `b.decision == Decision.AUTO_CLOSE`.

---

## 6. `torch_model.py` & `scripts/train_aegis_ctm.py` Audit

### 6.1 P0 — `tgt_head` Is Frozen Random & Never Synced
- **[torch_model.py:245-253, 271-278](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L245-L278):**
  ```python
  for p in self.tgt_head.parameters():
      p.data.mul_(1.0)  # Frozen random-orthogonal target projection stays stable with SIGReg
  ```
- **Three defects at once:**
  1. `p.data.mul_(1.0)` is a literal **no-op**.
  2. `nn.Linear` uses Kaiming-uniform init (**not** orthogonal), and `SiLU` breaks orthogonality anyway.
  3. `ctx_head` (`239`) takes `d_model + d_taint` whereas `tgt_head` (`246`) takes `d_model` — shapes don't even match for EMA copy!
- **Fix:** Give `tgt_head` identical architecture to `ctx_head` (or remove `tgt_head` and project directly from `tgt_encoder` into `d_latent` with EMA sync from an identical `online_head`), and actually EMA-update it inside `update_ema_target()`.

### 6.2 P0 — Temporal Alignment & Current-Event Leakage at Step `t`
Trace `t` inside [torch_model.py:207-210, 291-345](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L291-L345):
1. `x_seq[:, t]` encodes **`verb[t], src_type[t], dst_type[t], domain[t], cap[t], shape[t], taint[t]`**.
2. `cell.forward()` reads `s_{t-1} @ q(x_t)` — **leaking `cap[t], shape[t], verb[t], domain[t], taint[t]` into `o_seq[:, t]` via the query vector `q_t`**!
3. Line `321` concatenates **`batch["taint"][:, t]`** directly into `ctx_in` — and `train_aegis_ctm.py:186` fills `taint[:, t]` with **`birth_taint(event[t])`**, which is a direct deterministic encoding of `cap[t]` and `verb[t]` flags (`is_ingress`, `touches_cred`, `is_egress`, `touches_audit`, `is_honeytoken`, `is_encoded_or_packed`, `is_lateral`, `touches_persistence`, `MODIFY_POLICY`)!
4. Line `345` computes `jepa_err[:, t] = ((y_hat[:, t] - y_seq[:, t]) ** 2).mean(dim=-1)` — predicting **`y_seq[t]` from `z_seq[t]`**!
5. **Contradicts both comments:**
   - Line `338` (*"Predictor uses ONLY pre-event state, entity types, and continuous delta-t"*) is **FALSE**.
   - Line `255` (*"Predictor intentionally excludes raw attacker shape vector to stop shortcut cheating"*) is **VIOLATED** because `shape[t]` flows into `predictor` via `q_proj(x_t) -> s_{t-1} @ q_t -> z_seq[t]`.
   - Even **Ablation A1** (`use_delta_cfc=False`, line `312`) still leaks `taint[:, t]` into `z_seq[:, t]`!
6. **Window-start zero-state artifact (`301`):** At `t=0`, `sf = ss = 0` for every window, so `o_seq[:, 0]` is constant bias and `jepa_err[:, 0]` is systematically corrupted every `seq_len=48` events.
- **Fix:** Either:
  - **(Preferred)** Predict **next event `y_seq[:, t+1]`** from **`z_seq[:, t]`** + `(phi_dt[:, t+1], src_type[:, t+1], dst_type[:, t+1])` (so `z_seq[:, t]` legitimately represents post-event state after seeing `0..t`), masking `t=0` warmup steps if desired; **OR**
  - Compute `q_t` strictly from pre-event context `(src_type[t], dst_type[t], phi_dt[t])` and feed **pre-event** `taint[t-1]` (strictly excluding `birth_taint(t)`).

### 6.3 P0 — Unprotected Target Collapse Under `SIGRegLoss`
- **[torch_model.py:348-352, 385](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L348-L352):**
  - `self.sigreg(z_flat)` regularizes **only `z_seq`**, never `x_seq` or `y_seq`.
  - Because `tgt_encoder` is EMA of `encoder`, `encoder` can shrink weights to `0` so `y_seq` collapses to the constant bias `tgt_head(0)`. Then `predictor` trivially outputs `tgt_head(0)` (`inv_loss -> 0`), while `ctx_head` shapes bias/noise into an isotropic Gaussian (`reg_loss -> 0`).
  - **`compute_erank_ratio(z_flat)` (`385`) checks `z_seq`, NOT `y_seq`/`x_seq` — so the collapse guard stays green (~0.9) during total target collapse!**
- **Fix:** Apply `SIGRegLoss` (or VICReg variance floor) to `x_seq` / online target branch as well, and log `erank_ratio` for **both** `z_seq` and `y_seq`.

### 6.4 P0/P1 — AMP `bfloat16` / `float16` Numerical Stability Hazards
1. **Contractivity broken (P0, [torch_model.py:41-42, 217-222](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L217-L222)):**
   - Verified IEEE-754 rounding:
     - `bf16`: `0.999 -> 1.0`, `0.9999 -> 1.0`, `0.99995 -> 1.0`, `0.99999 -> 1.0`, `1.0 - 1e-4 -> 1.0`!
     - `fp16`: `0.9999 -> 1.0`, `0.99995 -> 1.0`, `0.99999 -> 1.0`, `1.0 - 1e-4 -> 1.0`!
   - **Fix:** Run `ContractiveDeltaCfCCell` state math (`a_f, a_s, b_f, b_s, s_fast, s_slow, einsum`) in explicit **`torch.float32`** with `autocast(enabled=False)`!
2. **`SIGRegLoss` precision loss (P1, [torch_model.py:79-91](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L79-L91)):** `dirs` uses `z.dtype`; phase `projs * xis` in `fp16`/`bf16` loses trigonometric accuracy and suffers mean-reduction cancellation over `B*T`. Cast `z` to `float32` inside `forward`.
3. **`vicreg_loss` overflow (P1, [torch_model.py:94-105](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L94-L105)):** `off_diag ** 2` overflows `fp16` (`65,504`) when `cov > 255`; `eps=1e-4` nears `fp16` subnormals. Cast to `float32`.
4. **`norm()` NaN gradient at zero (P1, [torch_model.py:210](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L210)):** `(v - pred_v).norm(dim=-1, keepdim=True)` has undefined gradient when `v == pred_v` (common under `fp16` underflow). Use `torch.sqrt((v - pred_v).pow(2).sum(dim=-1, keepdim=True) + 1e-8)`.
5. **`F.normalize(..., eps=1e-6)` (P1, [torch_model.py:202-203](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L202-L203)):** `eps=1e-6` is below `fp16` min normal (`6.1e-5`); cast to `float32`.
6. **`RMSNorm` overflow (P2, [torch_model.py:114-116](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L114-L116)):** `x.pow(2).mean()` overflows `fp16` if `|x| > 256`; compute variance in `float32`.
7. **`exp(-rate * phi_dt)` underflow (P2, [torch_model.py:217-218](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L217-L218)):** Zeroes out cleanly in `fp16` when `rate * phi_dt > 11` (kills gradients across sleep gaps).

### 6.5 P1/P2 — Training Script Bugs (`scripts/train_aegis_ctm.py`)
- **[train_aegis_ctm.py:160](file:///data/data/com.termux/files/home/ml_sec_model/scripts/train_aegis_ctm.py#L160) (P1):** `--entity-grouped` filters `if len(v) >= seq_len` (`48`) — **silently deletes short attack campaigns (often 100% of attacks!)** from training/calib/test! Pad short entity streams with a `valid_mask` instead.
- **[train_aegis_ctm.py:394](file:///data/data/com.termux/files/home/ml_sec_model/scripts/train_aegis_ctm.py#L394) (P2):** `model.update_ema_target()` runs even when `fp16` `GradScaler` skipped the optimizer step due to overflow.
- **[train_aegis_ctm.py:412-413](file:///data/data/com.termux/files/home/ml_sec_model/scripts/train_aegis_ctm.py#L412-L413) (P2):** Early-stopping `val_loss` includes stochastic `SIGReg` random projections (`torch.randn` every forward) — validation loss is non-deterministic! Use deterministic `inv_loss` (or fixed eval projections).
- **[train_aegis_ctm.py:465-486](file:///data/data/com.termux/files/home/ml_sec_model/scripts/train_aegis_ctm.py#L465-L486) (P2):** Test inference runs **without `autocast`** (mismatching train/val) and calls full `forward()`, which still executes training-only `SIGReg` + `rollout_loss` + CPU-syncing GPU `svdvals` (`erank_ratio`), skewing reported `latency_batch_p50/p95/p99_ms`.
- **[train_aegis_ctm.py:210](file:///data/data/com.termux/files/home/ml_sec_model/scripts/train_aegis_ctm.py#L210) (P2):** Empty window list produces 1D tensor `(0,)` instead of `(0, seq_len)`.
- **[train_aegis_ctm.py:356-363, 455](file:///data/data/com.termux/files/home/ml_sec_model/scripts/train_aegis_ctm.py#L356-L363) (P3):** `--resume` doesn't restore `scaler`, `history`, `bad_epochs`, or RNG state; crashes on `history[0]` if `start_epoch >= args.epochs`. `torch.load` (`461`) lacks explicit `weights_only` handling for PyTorch 2.6+.
- **[torch_model.py:372-373](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/torch_model.py#L372-L373) (P2):** `rollout_head` uses linear MSE against binary `[0, 1]` capability flags (better: `BCEWithLogitsLoss` for binary flags + MSE for continuous coords).
- **Scaling (P3):** Python `for t in range(seqlen)` loop (`torch_model.py:305`) won't scale cleanly to `seq_len=512+` without chunked/parallel DeltaNet scan.

---

## 7. `converters.py` Audit

### 7.1 Shared Utility Bugs
- **[converters.py:48-71](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/converters.py#L48-L71) (`extract_shape_features`, P2):**
  - Head+tail truncation at 512 chars is **middle-blind** (benign prefix/suffix hides arbitrarily large payload in the middle) and merges head-end + tail-start into a fake giant `max_tok`.
  - `entropy / 8.0` uses Unicode char counts instead of UTF-8 bytes (can exceed `1.0` on non-ASCII).
  - `b64_chars` counts ALL `isalnum()`, giving plain English prose `~0.85–0.95`.
- **[converters.py:80-99](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/converters.py#L80-L99) (`_parse_iso_ts`, P2):** Fails on 7-digit Windows .NET timestamps (`...1234567Z` in Python <3.11), `FILETIME`, epoch milliseconds (`>1e12`), and syslog format. Returns `fallback_ts=0.0` if omitted, triggering `AUD-06`.
- **[converters.py:273-295](file:///data/data/com.termux/files/home/ml_sec_model/aegis_ctm/converters.py#L273-L295) (`convert_otrf_zip`, P2):** JSONL-only (fails on JSON arrays/multi-line objects); `break` at `284` only breaks inner loop; no zip-bomb byte limit; sorting at `294` leaves `event_id` out of order.

### 7.2 OTRF / Mordor Windows Sysmon + Security (`convert_otrf_record`, lines 197–270)
- **P0 — Graph disconnection (`256-257`):** Salts `src` with `|src|` and `dst` with `|dst|` (verified: `cmd.exe` `dst_hash != src_hash`, `MATCH=False`). **Multi-hop taint propagation is 100% broken on Windows Sysmon.** Also ignores `ProcessGuid`/`SourceProcessGuid`/`TargetProcessGuid`, collapsing all instances of `powershell.exe` into one node.
- **P0 — Missing `Image`, `NewProcessName`, `QueryName`, `ObjectName`, `IpAddress`, `TargetUserName` (`203-204`):** Sysmon EventID 1 (`ProcessCreate`), 4688, 22 (`DNS`), and 4656/4663 all fall back to `dst_img = host`!
- **P1 — Hardcoded `is_egress=is_ingress=is_lateral=0.0`, `trust_src=0.7, trust_dst=0.75` (`244-247`):** **`INV-004` (exfil egress) and `crosses_trust_boundary` can NEVER fire on real OTRF Sysmon EventID 3 / 22 data.**
- **P1 — False-positive `"-enc"` substring (`212`):** Matches `-encoding utf8`, `content-encoding`, `my-encoder`.
- **P2 — Hardcoded `ingest_time = ts + 0.05` (`262`):** Disables dual-clock skew detection. `priv_src` misses `IntegrityLevel`/`TokenElevationType` (`244`). `is_persist` misses `runonce`, `startup`, `winlogon`, `ifeo`, `tasks`, `wmi`, `com` (`209`). `GrantedAccess` misses `0x1000`, `0x1400`, `0x0410`, `0x1438` (`211`).
- **Missing Windows EventIDs:**
  - **Auth / AD / Kerberos / NTLM:** `4624`, `4625`, `4648`, `4672`, `4768`, `4769`, `4771`, `4776`
  - **Account / Group / Service / Task Persistence:** `4720`, `4728`, `4732`, `4756`, `4697`, `4698`–`4702`, `7045`
  - **PowerShell:** `4103` (and `4104` ignores `Payload`/`ContextInfo`)
  - **Sysmon:** `2` (timestomp), `4` (service state), `6` (driver load/BYOVD), `9` (raw disk read/NTDS), `14` (reg rename), `15` (ADS/MOTW), `16` (config tamper), `17`/`18` (named pipes), `19`/`20`/`21` (WMI persistence), `23`/`26` (file delete), `25` (process hollowing/tampering)

### 7.3 BETH Linux eBPF CSV (`convert_beth_csv`, lines 300–355)
- **P0 — Graph disconnection (`342-343`):** `src` uses `f"{host}|p|{ppid}"`, `dst` uses `f"{host}|t|{pid}|{ename}"`. Parent/child hashes don't match **and** appending `|{ename}` splits every PID into a separate entity slot per syscall — destroying both taint lineage and Delta-CfC memory!
- **P1 — `args` never parsed (`314, 337`):** BETH `args` is a list of `{name, type, value}` dicts. Code only checks case-sensitive substrings `"shadow"|"passwd"|"ssh"` — never extracts `pathname`, `addr`/`port`, `open` flags (`O_WRONLY`/`O_CREAT`), `mmap`/`mprotect` `PROT_EXEC`, `setuid` target UID, or `ptrace` command.
- **P1 — Syscall mapping holes (`318-329`):**
  - `clone`/`fork`/`vfork`, `ptrace`, `mprotect`, `init_module`/`finit_module`, `bpf`, `process_vm_writev`, `memfd_create`, `mount`/`chroot`/`pivot_root`/`unshare`/`setns` (container escape!), `chmod`/`chown`, `bind`/`listen`/`accept`/`sendto`/`recvfrom` all fall through to `Verb.WRITE, EntityType.FILE` (or misclassified).
  - `open`/`openat` always maps to `Verb.READ` (ignoring write/trunc flags).
  - `unlink`/`rmdir` on `/var/log` or `.bash_history` never sets `AUDIT_TAMPER` / `touches_audit`.
  - `is_egress`/`is_ingress`/`is_lateral`/`touches_persistence` all hardcoded `0.0`.
  - Ignores `returnValue` (failed syscalls indistinguishable from successes).

### 7.4 NetFlow v2 / CIC-IDS CSV (`convert_netflow_csv`, lines 360–412)
- **P1 — Oscillating fabricated timestamp (`376`):** `ts = float(idx) * max(0.001, min(1.0, dur))` jumps **backward** whenever a short flow follows a long flow (e.g., `999.0 -> 1.0`), breaking chronology, `phi_dt`, `severity.py` hysteresis (`AUD-06`), and beacon detection!
- **P1 — Broken RFC1918 & IPv6 detection (`380, 385, 388`):** `startswith(("10.", "192.168.", "172.16.", "127."))` **misses `172.17.`–`172.31.`** (and `src_ip` omits `172.16.`/`127.` too!). Use stdlib `ipaddress.ip_address`.
- **P2 — Missing NetFlow/CIC features & mapping:** Ignores `PROTOCOL`, `TCP_FLAGS`, `IN_PKTS`/`OUT_PKTS` (`pps`, `bpp`, `bps`), `RETRANSMITTED_*`, `L7_PROTO`, `L4_SRC_PORT`, DNS fields, and beacon periodicity. Never emits `Verb.EXFIL`. `is_priv_port` (`378`) only checks 6 ports (misses `135, 139, 5985/5986, 1433, 3306, 5432, 2375/2376, 6443, 10250, 502, 102, 44818`). `dst` hash `f"{dst_ip}:{dport}"` (`402`) explodes entity slots on port scans. And `shape[3]` (`ratio`) & `shape[5]` (`is_dns`) are dropped by `memory.py:235`!

### 7.5 Missing Domain Converters (6 of 9 Advertised Domains)
No converters currently exist for:
- **GitHub Actions / GitLab CI / Supply-Chain (`SUPPLY_CHAIN_CICD`)**
- **AWS CloudTrail / GCP Audit / Azure Activity / Kubernetes Audit (`CLOUD_K8S_API`)**
- **MCP JSON-RPC (`tools/call`, `resources/read`) & AI Agent Traces (`AI_AGENT_MCP`)**
- **Okta / Entra ID / Duo / SAML / OIDC (`IDENTITY_IAM`)**
- **Zeek (`conn.log`, `dns.log`, `ssl.log`, `http.log`) / Suricata EVE / DARPA TC CDM**
- **OT/ICS (Modbus/DNP3/S7comm) & Email/Financial (`OT_ICS_IOT_MOBILE`, `SOCIAL_FINANCIAL`)**

---

## Recommended Fix Priority Order

1. **Fix `torch_model.py` correctness (P0):** Align `tgt_head` with `ctx_head` & actually EMA-sync; eliminate `t` leakage (predict `y_seq[:, t+1]` from `z_seq[:, t]` or pre-event query + `taint[t-1]`); add `SIGReg`/`erank` on `x_seq`/`y_seq`; force `float32` inside `ContractiveDeltaCfCCell`, `SIGRegLoss`, `vicreg_loss`, `RMSNorm`, and safe `norm()`.
2. **Fix taint semantics & pinning (P0):** Separate `CONTEXT_BITS` vs `HIGH_RISK_BITS`; acquire actor-side taint on `src` for `CRED_STORE`/`MEM_OR_LSASS`/`HONEYTOKEN`/`AUDIT_LOG`; replace `severity.py:292,295` with `max(last_time, timestamp)`; add non-bipartite regression tests to `eval_purple_suite.py`!
3. **Fix converter graph connectivity & timestamps (P0/P1):** Remove `|src|`/`|dst|` and `|p|`/`|t|{ename}` salts; use `ProcessGuid` where available; extract `Image`/`NewProcessName`/`QueryName`/`ObjectName`; parse BETH `args` safely with `ast.literal_eval`; fix NetFlow timestamp monotonicity + `ipaddress` RFC1918/IPv6.
4. **Bound DoS surfaces & O(n) hotspots (P1):** Cap `SeverityAdaptiveController._states` + `recent_sources`, prioritize `_risk_shard` eviction by risk (not LRU), replace `conformal.py` `list.pop(0)`/`insort` with `deque` + chunked sorted structure, cap `S4` `alpha_mult` safely, and use `ingest_time` monotonic clock for `_check_deep_budget`.
5. **Close parity, schema & coverage gaps (P1/P2):** Unify `engine.py` with `policy_for_tier`, remove `_chain_risk` duplication, fix `memory.py._project_event` blind spots (and read `s_slow`), wire `aegis_tiers.json` + propagated taint into `train_aegis_ctm.py`, mask short `--entity-grouped` streams instead of dropping, add volume/ratio/fan-out/beacon accumulators, and implement CloudTrail/K8s/MCP/GitHub Actions converters + missing Windows EventIDs & Sysmon events.
