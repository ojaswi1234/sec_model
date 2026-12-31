# 07 — Threat-Intel-Driven Optimizations (v0.2 → v0.3)

Synthesized from **4 parallel specialized agents** researching 2025–2026 real-world breaches, OWASP GenAI/Agentic/API taxonomies, DFIR velocity reports, and a line-by-line audit of Aegis-CTM:
- [01_supply_chain_cloud_iam.md](threat_intel/01_supply_chain_cloud_iam.md) — CI/CD (`tj-actions`, `reviewdog`, `Shai-Hulud`, `ChainDrop`, `Trivy→LiteLLM`, `Nx Console`, `Clinejection`), Cloud/OAuth (`Salesloft/Drift`, `ShinyHunters`/`Gainsight`), Edge zero-days (`ToolShell`, `Oracle EBS`, `CitrixBleed 2`, `FortiCloud SSO`, `PAN-OS`, `Cisco ISE/FMC`, `Ivanti`).
- [02_ai_agentic_mcp_owasp.md](threat_intel/02_ai_agentic_mcp_owasp.md) — OWASP LLM 2025 + Agentic ASI 2025/2026, MCP poisoning/shadowing/line-jumping/rug-pulls (`CVE-2025-6514`, Cursor `CVE-2025-54135/54136`), EchoLeak (`CVE-2025-32711`), CamoLeak, Copilot (`CVE-2025-53773`), Claude Code (`CVE-2025-55284`), `GTG-1002`, LLMjacking, multi-agent RAG laundering.
- [03_apt_ransomware_lotl_dfir.md](threat_intel/03_apt_ransomware_lotl_dfir.md) — M-Trends 2025/2026 (22 s handoff, 122 d DPRK dwell, 30% prior compromise), CrowdStrike GTR (27 s fastest breakout, 82% malware-free), Scattered Spider/Akira/Qilin/Cl0p, ESXi (`VMSA-2025-0004`), multi-driver BYOVD, RMM daisy-chaining (+277%), Salt Typhoon (`JumbledPath`), Bybit $1.5B Safe{Wallet}, BPFDoor/VoidLink, ClickFix/FileFix, APT29 device-code phishing.
- [04_aegis_codebase_gap_audit.md](threat_intel/04_aegis_codebase_gap_audit.md) — Verified P0/P1 bugs across `torch_model.py`, `memory.py`, `severity.py`, `conformal.py`, `engine.py`, `converters.py`, and `train_aegis_ctm.py`.

---

## P0 Bug Fixes Applied (Must-Fix Before GPU Runs)

| ID | File | Bug Found by Auditor | Fix in v0.3 |
| :--- | :--- | :--- | :--- |
| **B1** | `torch_model.py` | Frozen random `tgt_head` (`mul_(1.0)` no-op) + shape mismatch vs `ctx_head` | Deep-copy `ctx_head` → `tgt_head`; true EMA update on **both** `tgt_encoder` & `tgt_head` |
| **B2** | `torch_model.py` | Current-event `t` leakage (`o_seq[t]` queried `x[t]`, `ctx_in[t]` concatenated stateless `birth_taint[t]`) | Strictly shift context to **pre-event** (`o_seq` from `s_{t-1}` via prev query; `taint_prev` shifted right by 1) predicting `y_seq[t]` |
| **B3** | `torch_model.py` | `SIGReg` & `erank` checked only `z_seq`, missing target/encoder collapse | Apply `SIGReg` to both `z_seq` and online `x_seq` (plus log `erank_x` & `erank_y`) |
| **B4** | `torch_model.py` | AMP `bf16`/`fp16` rounds `0.9999` / `1-1e-4` to `1.0`, breaking **Theorem 1**; `norm()` NaN grad at 0 | Force Delta-CfC cell, `SIGRegLoss`, `vicreg_loss`, `RMSNorm`, `F.normalize` into **`float32`**; epsilon inside `sqrt` |
| **B5** | `memory.py` | `birth_taint` missed acting `src` (`proc_A -> lsass` then `proc_A -> evil_ip` failed `INV-004`!) | Propagate sensitive read/access taint onto **both** `src` and `dst` |
| **B6** | `memory.py` / `invariants.py` / `engine.py` | Context taint bits (`LOW_PRIV`, `EXT_NET`, etc.) pinned **99.2%** of benign entities & rejected **99.7%** of calibration updates | Split **`HIGH_RISK_TAINT_BITS`** (pin & freeze) from **`CONTEXT_TAINT_BITS`** (propagate for chain rules without freezing benign traffic) |
| **B7** | `severity.py` | Unconditional `last_time = timestamp` let a backdated `t=0` event wipe `S3_HIGH` → `S0_AMBIENT`! | Monotonic `max(state.last_time, timestamp)` + explicit backward-clock tamper flag + bounded LRU `_states` |
| **B8** | `converters.py` | OTRF (`|src|` vs `|dst|`) & BETH (`|p|` vs `|t|{pid}|{ename}`) hash salting shattered entity lineage | Canonical entity key (`host|img` for OTRF, `host|pid` for BETH) + full EventID 1/22/4656/4624/4625/4697/4698/4720/4732/4768/4769/4776/7045/4103/Sysmon 15-25 coverage + proper RFC1918/IPv6 + monotonic NetFlow ts |
| **B9** | `conformal.py` / `severity.py` | `S4` `alpha_mult=40.0` pushed `alpha_prime` to `0.48` (48% benign alert storm); `p_value` ignored `alpha_mult`/`eps`; `pop(0)` was $O(n)$ | Cap `alpha_mult` safely (`1, 1.5, 3, 6, 10`) & `eff_alpha <= 0.15`; consistent trimmed `p_value`; `deque` FIFO buffer |
| **B10** | `memory.py` | `_project_event` dropped `cap[12..15]` and odd `shape` indices (incl. `entropy` & NetFlow `ratio`); `s_slow` dead; global $O(N)$ `host_churn_rate` | Full-coverage mixing projection; read both `s_fast` & `s_slow`; $O(1)$ bucketed churn counter; risk-aware `_risk_shard` eviction |

---

## High-ROI Threat-Intel Upgrades (2025–2026 Breaches → Compact v0.3 Ontology)

Keeping the architecture minimal and bounded (fits directly into `Base`/`Fleet` 24-bit taint budgets!):

### 1. Expanded Schema (`aegis_ctm/schema.py`)
- **`EntityType` (10 → 16):** add `MEMORY_STORE`, `RULES_CONFIG`, `LLM_GATEWAY`, `OAUTH_APP`, `CI_WORKFLOW`, `EDGE_APPLIANCE` (covers MCP/RAG, `.cursorrules`/`.mcp.json`, LiteLLM/vLLM, Salesforce/Drift OAuth, GitHub Actions, SharePoint/Citrix/FortiOS/routers, backup/hypervisor mapped via `role_id` + capability flags!).
- **`Verb` (16 → 22):** add `DELEGATE_OAUTH`, `ASSUME_ROLE`, `PUBLISH_ARTIFACT`, `BULK_QUERY`, `TAG_REPOINT`, `HEARTBEAT_LOSS`.
- **`TaintBit` (16 → 24):** add `MEM_POISON_RISK`, `RULES_TAMPERED`, `SCHEMA_DRIFT`, `PEER_AGENT_HOP`, `MUTABLE_REF_SHIFT`, `DELEGATED_NHI_TOKEN`, `SESSION_OR_KEY_FORGED`, `BACKUP_OR_EDR_TAMPER`.
- **`CapabilityCoords` (16 → 24 floats):** add `is_config_or_rules_surface`, `is_memory_store_rw`, `is_schema_hash_changed`, `is_oauth_or_nhi_flow`, `is_cross_account_boundary`, `is_bulk_fanout_or_sweep`, `is_backup_or_hypervisor`, `is_log_sink_or_stdout`.
- **`extract_shape_features` (16 → 20 floats):** add `ansi_escape_ratio`, `invisible_unicode_ratio`, `b64_hex_run_density`, `template_delimiter_depth` (catches **MCP line jumping**, ClickFix/obfuscated PowerShell, and encoded exfil without any LLM!).

### 2. New Auditable Symbolic Invariants (`aegis_ctm/invariants.py`)
- **`INV-007` — AI Agent Self-Elevation / Rules & Config Tampering** (`OWASP ASI03/LLM06`, Cursor `CVE-2025-54135/54136`, Copilot `CVE-2025-53773`, `Clinejection`).
- **`INV-008` — Persistent Memory Laundering & MCP Tool Rug Pull** (`OWASP LLM08/ASI06/ASI07`, TOFU `schema_hash` mutation on `TOOL_MCP`).
- **`INV-009` — CI/CD Supply Chain, Mutable Tag Repoint & Log-Sink Exfil** (`tj-actions`, `reviewdog`, `Shai-Hulud`, `ChainDrop`, `Trivy→LiteLLM` — **allowlist skepticism: SLSA/publisher sigs never clear taint!**).
- **`INV-010` — Zero-Staging OAuth/SaaS Bulk Exfil & Forged Session/Key** (`Salesloft/Drift`, `ShinyHunters`, `APT29 Graph API`, `CitrixBleed 2`, `ToolShell`).
- **`INV-011` — Recovery Denial, Hypervisor Kill & BYOVD EDR Blindness** (`Akira`, `Qilin`, `VMSA-2025-0004`, `HEARTBEAT_LOSS` after kernel driver load).
- **`INV-012` — Unauthorized RMM Daisy-Chaining, Edge Tunnel & eBPF/LKM Rootkit** (≥2 distinct RMM roles on host, `Salt Typhoon` `JumbledPath`, `VoidLink`/`BPFDoor`).

### 3. Temporal & Memory Upgrades (`aegis_ctm/memory.py`)
- **Slow taint half-life:** `14d` → **`120d`** (catches 122-day DPRK IT worker & multi-month OAuth/telecom dwell).
- **TOFU `schema_hash` pinning:** detects silent MCP tool-description edits & mutable GitHub Action tag repoints!
- **Acting-`src` taint propagation:** `proc_A` reading `lsass`/vault/memory/honeytoken is immediately tainted so any subsequent egress triggers `INV-004` / `INV-010`!
- **Cloud/CI/MCP converters** added in `aegis_ctm/converters.py` (`convert_cloudtrail_record`, `convert_github_action_record`, `convert_mcp_event`).
