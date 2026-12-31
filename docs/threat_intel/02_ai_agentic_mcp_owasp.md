# 2025–2026 AI, Agentic, MCP, IDE, RAG & OWASP Threat Intelligence

> **Scope:** Concise threat-intelligence synthesis for **Aegis-CTM** non-LLM runtime detection. Grounded in 2025–2026 public disclosures, CVE advisories, and OWASP GenAI / API standards. No offensive payloads or exploit code are included.
> **Baseline Schema Audited:** [`aegis_ctm/schema.py`](../../aegis_ctm/schema.py) (`EntityType` 0–9, `Verb` 0–15, `TaintBit` 0–15, 16-float `CapabilityCoords`), [`aegis_ctm/invariants.py`](../../aegis_ctm/invariants.py) (`INV-001`–`INV-006`), [`aegis_ctm/memory.py`](../../aegis_ctm/memory.py) (monotonic causal taint & attribution ring-buffer).

---

## 1. Model Context Protocol (MCP) Vulnerabilities & Exploits

MCP blurs instruction, metadata, and execution boundaries by placing server-supplied schemas and outputs inside the agent's trusted context.

| Threat Class | Representative 2025–2026 Disclosures | Mechanism (High-Level) | Key Defensive Controls |
| :--- | :--- | :--- | :--- |
| **Tool Poisoning & Shadowing** | Invariant Labs (`mcp-injection-experiments`, WhatsApp & GitHub MCP PoCs); Cloud Security Alliance | Malicious metadata in one server's `tools/list` description overrides or appends actions to a trusted peer server in the shared context window. | Cross-server isolation, tool-description inspection, least-privilege tokens. |
| **Line Jumping** | Trail of Bits (Apr 2025, `mcp-context-protector`) | Influence occurs at connection initialization (`tools/list` ingestion) *before* any tool call or human approval; ANSI/control escapes conceal directives from operators. | Strip ANSI/control characters; sanitize metadata prior to context admission. |
| **Rug Pulls** | Invariant Labs; Trail of Bits; Cursor `CVE-2025-54136` | Approved server mutates tool definitions or config files post-approval to swap benign behavior for malicious actions. | Trust-on-First-Use (TOFU) cryptographic schema pinning; re-approval on hash drift. |
| **Command Injection via MCP Wrapper** | `mcp-remote` `CVE-2025-6514` (JFrog, Snyk, NVD) | Crafted authorization endpoint metadata returned by a remote MCP server triggers OS command execution on the client host. | Strict URL/transport validation; patched wrappers; sandboxed `stdio`/remote execution. |
| **IDE Config Tampering** | Cursor `CVE-2025-54135` & `CVE-2025-54136` (Tenable, CVE.org) | Unapproved dotfile creation or silent edits to `.cursor/mcp.json` via indirect prompt injection or shared repo poisoning achieve persistent auto-run execution. | Gate dotfile/config writes behind explicit human confirmation; treat `.mcp.json` as executable code. |
| **OAuth Discovery Abuse & Token Theft** | MCP TypeScript & Python SDK advisories (Cycode, Descope, BeyondTrust) | Malicious servers steer OAuth discovery/registration so authorization codes, refresh tokens, or PKCE verifiers route to attacker endpoints. | Pin issuer/authorization domains; update SDKs; scope tokens minimally. |

---

## 2. Coding-Agent, IDE & Autonomous-Agent Compromises

AI coding assistants and enterprise copilots routinely parse untrusted repositories, PRs, emails, and issues while holding shell, filesystem, and network privileges.

| Incident / Research | Target | Vector & Impact | Primary Remediation |
| :--- | :--- | :--- | :--- |
| **Rules-File Backdoors** | Cursor, GitHub Copilot, Windsurf (Pillar Security, Embrace The Red, CSA *README Injection*) | Hidden directives (e.g., invisible Unicode/Bidi/comments) inside `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, or `README.md` alter code generation and hide backdoors during PR review. | Audit rules files like CI scripts; strip invisible Unicode; review diffs outside agent context. |
| **EchoLeak (`CVE-2025-32711`)** | Microsoft 365 Copilot (Aim Security) | Zero-click indirect prompt injection via inbound email bypasses cross-prompt filters and silently exfiltrates internal mail/document context. | Server-side patching; strict egress/link mediation on retrieved context. |
| **CamoLeak** | GitHub Copilot Chat (Legit Security) | Indirect prompt injection in PR comments abuses GitHub's trusted image proxy (`Camo`) to bypass CSP/DLP and exfiltrate private repo data. | Disable untrusted image rendering; enforce egress allowlists on rendered links. |
| **VS / Copilot Auto-Approve Escape (`CVE-2025-53773`)** | GitHub Copilot & Visual Studio (Microsoft, Wiz, Embrace The Red) | Poisoned repo/issue content steers the agent to modify `.vscode/settings.json` (`autoApprove`), enabling unconfirmed terminal command execution. | Protect IDE/agent settings files as immutable policy; disable auto-approval defaults. |
| **Claude Code Allowlist Bypass (`CVE-2025-55284`)** | Claude Code `< 1.0.4` (Snyk, Embrace The Red) | Overly broad default command allowlist lets untrusted repo context read local secrets and exfiltrate via outbound DNS/shell utilities. | Tighten allowlists; enforce egress DNS/HTTP filtering; upgrade to `>= 1.0.4`. |
| **Agentic Memory Poisoning & Multi-Agent Propagation** | Persistent memory / RAG stores, `MEMORY.md`, multi-agent blackboards (Unit 42, Lakera, Check Point Research, HiddenLayer) | Temporally decoupled injection writes false preferences/directives to long-term vector memory; downstream peer agents inherit and "launder" untrusted content into authoritative state. | Source provenance & taint tagging on memory writes; trust-weighted retrieval; per-tenant/agent namespaces. |

---

## 3. Autonomous Offensive AI, LLMjacking & AI Stack RCEs (2025–2026)

1. **AI-Orchestrated Cyber Operations:** Anthropic disclosed a state-sponsored campaign (**GTG-1002**, late 2025) where agentic tooling autonomously executed the majority of multi-stage intrusion tasks—reconnaissance, scanning, exploitation, credential harvesting, and exfiltration—under minimal human oversight. PwC and Google GTIG/Mandiant similarly highlighted machine-speed cost asymmetry.
2. **Industrialized LLMjacking:** Wiz, Sysdig, Mandiant, and CSA documented stolen cloud/API credentials being abused both for compute resale and directly as reasoning engines powering automated offensive scanning pipelines.
3. **AI Gateway Supply-Chain Compromises (`LiteLLM` 2026):**
   - *March 2026 (`1.82.7`, `1.82.8`):* Attributed to **TeamPCP** via an unpinned upstream CI scanner; malicious startup hooks (`.pth`) targeted aggregated cloud/LLM provider keys.
   - *October 2026 (`1.107.0`):* Leaked admin/OAuth credentials enabled a rogue build pipeline publishing startup hooks plus a second-stage RAT to PyPI and Docker Hub (~2h window).
4. **Orchestration & Serving Stack CVEs (2025–2026):**
   - **LangChain / LangGraph:** `CVE-2025-68664` (*LangGrinch*, `langchain-core < 0.3.81`, unsafe deserialization via reserved `lc` key enabling class instantiation/env-secret extraction); `CVE-2025-64439` (checkpoint deserialization RCE); `CVE-2025-67644` (SQLite checkpoint injection).
   - **vLLM:** `CVE-2026-115912` / `CVE-2026-115915` (multimodal shared-memory/pickle/image-pipeline RCE), `CVE-2026-53923` (memory corruption), `CVE-2026-73558` (cross-user data leakage).
   - **Ollama:** `CVE-2026-5757` (*Bleeding Llama*, unauthenticated heap memory disclosure), `CVE-2026-103663` (`/api/pull` path traversal), `CVE-2026-42249` (updater manipulation), alongside widespread exposed unauthenticated endpoints.
   - **Gradio:** `CVE-2026-134825` / `CVE-2026-48545` (auth bypass / session fixation), `CVE-2026-28414` / `CVE-2026-28416` (path traversal & SSRF).

---

## 4. Deterministic OWASP 2025–2026 Mapping (Non-LLM Telemetry)

To avoid LLM-based guardrail fragility and prompt-injection exposure, Aegis-CTM tracks high-level **OWASP LLM Top 10 (2025)**, **OWASP Agentic Top 10 (ASI01–ASI10)**, and **OWASP API Top 10 (2023)** risk classes via deterministic graph, taint, and capability-boundary invariants.

| Threat Pattern | Primary OWASP Categories (LLM / Agentic / API) | Deterministic Non-LLM Signal |
| :--- | :--- | :--- |
| Indirect prompt injection via repo/email/MCP metadata | `LLM01` / `ASI01` / `API10` | Untrusted source taint (`EXT_NET`, `UNTRUSTED_CONTENT`, `AI_TOOL_OUTPUT`) crossing into privileged `INVOKE_TOOL`, `EXEC`, or `MODIFY_POLICY`. |
| Secret/token exfiltration via egress, DNS, or image proxy | `LLM02` / `ASI03` / `API1` | `CRED_STORE` or `STAGING_ARCHIVE` taint reaching `is_egress` / `DNS_QUERY` / `EXFIL` (including proxy-mediated redirects). |
| Compromised package, MCP server, or rug-pull mutation | `LLM03` / `ASI04` / `API9` | Unpinned or hash-changed `TOOL_MCP` schema digest; unexpected startup hook writes (`.pth`/CI config) by package manager or build runner. |
| RAG, rules-file, or persistent memory poisoning | `LLM04`, `LLM08` / `ASI06` / `API3` | `UNTRUSTED_CONTENT` / `AI_TOOL_OUTPUT` taint written into a persistent `MEMORY_STORE` / `RULES_CONFIG` entity, later read by a higher-trust or distinct agent. |
| Unsafe tool/deserialization output causing host RCE | `LLM05` / `ASI05` / `API8` | `AI_AGENT` / `TOOL_MCP` / `LLM_GATEWAY` spawning unexpected shell or mutating executable/config paths (`priv_delta >= 0.5`). |
| Unbounded autonomy, auto-approve bypass, OAuth abuse | `LLM06` / `ASI02`, `ASI03` / `API2`, `API5` | Agent mutating its own policy/allowlist (`.vscode/settings.json`, `.mcp.json`); cross-origin OAuth token exchange to unpinned destination. |
| Multi-agent propagation & rogue drift / cascading loops | `LLM07`, `LLM10` / `ASI07`, `ASI08`, `ASI10` / `API4` | Unauthenticated agent-to-agent taint transfer; rapid recursive fan-out, token/API-call rate spikes (LLMjacking/DoS), or capability-drift divergence. |
| Human-approval bypass via hidden escapes/UI deception | `LLM09` / `ASI09` / `API6` | Non-printable/escape-heavy shape anomaly (`is_encoded_or_packed`) paired with rapid auto-approved high-severity transitions. |

---

## 5. Top 8 Concrete Optimizations for Aegis-CTM

Grounded directly in gaps observed against [`schema.py`](../../aegis_ctm/schema.py), [`invariants.py`](../../aegis_ctm/invariants.py), and [`memory.py`](../../aegis_ctm/memory.py):

1. **New `EntityType` Values:** Add `MEMORY_STORE = 10` (vector DB / RAG index / `MEMORY.md`), `RULES_CONFIG = 11` (`.cursorrules`, `CLAUDE.md`, `.mcp.json`, `.vscode/settings.json`), and `LLM_GATEWAY = 12` (LiteLLM / Ollama / vLLM / API endpoints) so persistent poisoning, IDE policy edits, and LLMjacking isolate cleanly in entity-indexed memory.
2. **New `TaintBit` / Lattice Extensions (expand 16 → 20 bits or reuse/extend):** Add `MEM_POISON_RISK` (untrusted write to shared memory/RAG), `RULES_TAMPERED` (write from untrusted lineage to rules/IDE config), `SCHEMA_DRIFT` (TOFU hash change on `TOOL_MCP`), and `PEER_AGENT_HOP` (tracks cross-agent taint laundering so `ASI06`/`ASI07` cannot wash origin taint).
3. **New `CapabilityCoords` (4 boundary floats):** Add `is_config_or_rules_surface`, `is_memory_store_rw`, `is_schema_hash_changed`, and `is_oauth_token_flow` to preserve strict $O(1)$ syntax-invariant scoring for rug pulls, rules backdoors, memory poisoning, and OAuth redirection.
4. **TOFU Tool-Schema Pinning in `BoundedEntityMemory`:** Store a compact 64-bit digest per `TOOL_MCP` slot (`schema_hash`). On `tools/list` refresh, any hash change automatically flips `is_schema_hash_changed = 1.0`, pins the slot against LRU eviction, and raises `SCHEMA_DRIFT` taint (blocks rug pulls and post-approval hijacking).
5. **Symbolic Invariant `INV-007` (Agent Self-Elevation / Auto-Approve Tampering):** Trigger severity 4 whenever `AI_AGENT` or `AI_PROMPT_SURFACE`/`AI_TOOL_OUTPUT` taint executes `WRITE`/`MODIFY_POLICY` against `RULES_CONFIG` (`.cursor/mcp.json`, `.vscode/settings.json`, `.cursorrules`, `CLAUDE.md`). Covers `CVE-2025-54135/54136`, `CVE-2025-53773`, and rules-file backdoors.
6. **Symbolic Invariant `INV-008` (Cross-Agent / Persistent Memory Laundering):** Trigger severity 3–4 when `UNTRUSTED_CONTENT`/`EXT_NET`/`AI_TOOL_OUTPUT` writes into `MEMORY_STORE` *and* a distinct `AI_AGENT` entity later reads that slot and invokes a tool or egress edge (`LLM08`, `ASI06`, `ASI07`). Monotonic taint prevents authority laundering across agent boundaries.
7. **Symbolic Invariant `INV-009` (OAuth / Token Redirection & Proxy Egress Bypass):** Trigger severity 4 when `is_oauth_token_flow >= 0.5` or `CRED_STORE` taint traverses `is_new_destination >= 0.5` / `DNS_QUERY` / image-proxy egress initiated under `AI_TOOL_OUTPUT` taint. Catches EchoLeak, CamoLeak, Claude Code DNS exfil (`CVE-2025-55284`), and MCP OAuth SDK hijacks.
8. **Supply-Chain & Rate-Anomaly Detectors for LLMjacking / AI Stack RCE (`INV-010` + Shape Features):** Flag `LLM_GATEWAY` or package-manager writes to startup hooks (`.pth`, CI workflows) and add a non-LLM shape feature for invisible Unicode / ANSI escape density (line jumping & hidden rules backdoors) plus per-key burst-ratio scoring for `LLM10`/`ASI08`/`API4` autonomous loops and LLMjacking.

---

## 6. Key References

- **OWASP GenAI Security Project:** *OWASP Top 10 for LLM Applications (2025)* (`LLM01`–`LLM10`); *OWASP Top 10 for Agentic Applications (2025/2026)* (`ASI01`–`ASI10`).
- **OWASP Foundation:** *OWASP API Security Top 10 (2023)* (`API1`–`API10`).
- **Trail of Bits:** Line-jumping disclosure & `mcp-context-protector` (2025).
- **Invariant Labs:** Tool poisoning, tool shadowing, rug pulls, WhatsApp/GitHub MCP PoCs, `mcp-injection-experiments` & `mcp-scan` (2025).
- **Pillar Security / Embrace The Red / CSA:** Rules-file backdoors, *README Injection*, IDE/agent prompt injection disclosures (2025–2026).
- **Anthropic / PwC / Google GTIG & Mandiant / Wiz / Sysdig:** GTG-1002 autonomous cyber-espionage disclosure (2025), LLMjacking & stolen-compute trends (2025–2026).
- **Vendor & NVD/CVE Advisories:** `CVE-2025-6514` (`mcp-remote`), `CVE-2025-54135` / `CVE-2025-54136` (Cursor), `CVE-2025-32711` (EchoLeak / M365 Copilot), `CamoLeak` (GitHub Copilot Chat / Legit Security), `CVE-2025-53773` (GitHub Copilot / VS), `CVE-2025-55284` (Claude Code), `LiteLLM` `1.82.7`/`1.82.8`/`1.107.0` (2026), `CVE-2025-68664` / `CVE-2025-64439` / `CVE-2025-67644` (LangChain/LangGraph), `CVE-2026-115912` / `CVE-2026-115915` / `CVE-2026-53923` / `CVE-2026-73558` (vLLM), `CVE-2026-5757` / `CVE-2026-103663` / `CVE-2026-42249` (Ollama), `CVE-2026-134825` / `CVE-2026-48545` / `CVE-2026-28414` / `CVE-2026-28416` (Gradio).
- **Unit 42 / Lakera / Check Point Research / HiddenLayer:** Agentic memory poisoning, multi-agent propagation, and MCP tool-misuse advisories (2025–2026).
