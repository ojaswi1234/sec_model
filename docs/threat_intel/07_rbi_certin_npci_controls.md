# 07 — Indian Banking & Payment Cyber Compliance Mapping (RBI · CERT-In · NPCI/RBIH · NCIIPC · DPDP, 2024–2026)

> **Scope & Purpose:** Dense, citation-backed mapping of Indian banking, NBFC, UCB, and Payment System Operator (PSO) cybersecurity, fraud-risk, incident-reporting, critical-infrastructure, and privacy regulations (2024–2026) to the **Aegis-CTM v0.3** architecture.
>
> **Verification Notice:** Every circular reference, effective date, monetary penalty, and statutory provision below is grounded in retrieved official Indian regulatory notices (RBI, CERT-In, PIB/MeitY, RBIH, NPCI, DFS) and corroborated legal/Big-4 analyses (KPMG India, PwC India, EY India, AZB & Partners, Khaitan & Co, Trilegal, DSCI, ELP). Where an item originates from secondary press coverage rather than a directly retrieved primary adjudication order, it is explicitly flagged.

---

## Executive Snapshot: 2024–2026 Regulatory Inflection Points

India's BFSI cyber-regulatory landscape shifted from fragmented, checklist-driven circulars to **consolidated, board-liable, zero-transition Master Directions** paired with **real-time public-infrastructure fraud intelligence** and **enforceable statutory privacy rules**:

| Date | Instrument / Milestone | Issuing Body | Impact on Security ML & Telemetry |
| :--- | :--- | :--- | :--- |
| **Apr 28, 2022** *(enforced 2024–2026)* | Directions `No. 20(3)/2022-CERT-In` under Sec. 70B(6), IT Act 2000 *(+ May 2022 FAQs, 44 Qs)* | CERT-In | **6-hour** reporting (20 Annexure-I categories), **180-day** rolling logs in India, **NIC/NPL NTP sync**, non-transferable duty across MSSPs |
| **Apr 1, 2024** *(repealed Jul 31, 2026)* | Master Direction on IT Governance, Risk, Controls and Assurance Practices, 2023 (`RBI/2023-24/107`, `DoS.CO.CSITEG/SEC.7/31.01.015/2023-24`) | RBI | Board ITSC, independent CISO, change/patch/DR/vendor controls, risk-based IS Audit |
| **Apr 24, 2024** *(lifted Feb 12, 2025)* | Sec. 35A Banking Regulation Act restriction on **Kotak Mahindra Bank** | RBI | Landmark enforcement proving IT/cyber deficiencies directly halt digital onboarding & card issuance |
| **Jul 15, 2024** | Revised Master Directions on **Fraud Risk Management** (Banks/AIFIs, Co-operative Banks, NBFCs/HFCs) | RBI | Mandatory **Early Warning Signals (EWS)**, Red Flagged Accounts (RFA), analytics integration, *Rajesh Agarwal* natural-justice due process |
| **Jul 30, 2024** *(consolidated Nov 5, 2026)* | Master Directions on Cyber Resilience & Digital Payment Security Controls for **non-bank PSOs** | RBI | Extended bank-grade cyber controls & contractual vendor flow-downs to PAs, PPIs, card networks, WLAOs, BBPOUs |
| **Jun 27, 2025** *(effective Jan 1, 2026)* | **AePS** Due Diligence of Touchpoint Operators (`RBI/2025-26/63`, `CO.DPSS.POLC.No.S339/02-01-001/2025-26`) | RBI | Mandatory ATO KYC, 3-month inactivity re-KYC, real-time velocity monitoring, EFRMS/SIEM integration |
| **Jul 25, 2025** | **Comprehensive Cyber Security Audit Policy Guidelines v1.0** | CERT-In | Annual audits exclusively by CERT-In empanelled auditors, CVSS/EPSS scoring, India-resident audit artifacts, 5-day reporting |
| **Aug 13, 2025** | **FREE-AI** Committee Report (*Framework for Responsible and Ethical Enablement of AI*) | RBI | "7 Sutras" incl. *Understandable by Design*, accountability, safety/resilience, model drift monitoring |
| **Sep 25, 2025** *(effective Apr 1, 2026; cross-border Oct 1, 2026)* | Directions on **Authentication Mechanisms for Digital Payment Transactions** | RBI | Dynamic 2FA beyond SMS OTP; mandates **risk-based authentication (RBA)** using behavioral/device/velocity context |
| **Oct 2025** | Incorporation of **IDPIC** (*Indian Digital Payment Intelligence Corporation*, Sec. 8 not-for-profit) | Consortium / RBI / DFS / RBIH | Neutral national utility operating **DPIP** & privacy-preserving **Smart Registry** alongside **MuleHunter.ai** |
| **Nov 13–14, 2025** *(substantive compliance May 13, 2027)* | **DPDP Rules, 2025** (operationalizing DPDP Act, 2023) | MeitY | **Rule 6** 1-year system/access log retention & safeguards (up to ₹250 Cr penalty); **Rule 7** 72-hr breach report to DPBI (up to ₹200 Cr) |
| **Jul 31, 2026** *(immediate effect)* | **Cybersecurity, Technology: Risk, Resilience and Assurance Framework Directions, 2026** (e.g., Commercial Banks `RBI/DoS/2026-27/410`; separate UCB, NBFC, SFB/PB, AIFI, CIC editions) | RBI | **Immediate-effect consolidation** replacing 2016 CSF & 2023 IT Gov MD with **no transition period**; 24/7 tiered CSOC, SIEM correlation, emergency patching, 6-hr **DAKSH** reporting, half-yearly VA / annual PT |
| **Sep 2026** | **UPI Consolidated Circular** (incorporating API throttling `NPCI/UPI/OC/215A/2025-26`, UPI Circle `OC 201`, RASP) | NPCI | Strict TPS caps, Balance Enquiry (50/app/day), List Account/Key anti-enumeration caps, SIM/device binding, annual CERT-In empanelled audit |
| **Nov 5, 2026** | Consolidated Master Directions for **non-bank PSOs** (`RBI/DPSS/2026-27/475`) | RBI | Unifies Jul 2024 PSO controls, third-party ATM Switch ASP controls & system audit scopes |
| **Dec 10, 2026** | **Guidance on Responsible Adoption of AI (RAAI) in the Financial Sector, 2026** | RBI | Operationalizes FREE-AI: **HITL / HOTL / HIC** tiers, principal-factor explainability, red-teaming, kill-switches (voluntary reference ahead of binding rules) |

```mermaid
flowchart LR
    subgraph TELEMETRY["Indian BFSI Telemetry Planes"]
        CBS["CBS / Office Accounts / Switches"]
        PAY["UPI / IMPS / AePS / API Rails"]
        IAM["Cloud / Vendor / Privileged Access"]
        AI["AI / Agentic / Model Gateways"]
    end

    subgraph AEGIS["Aegis-CTM v0.3 Core (Zero-PII, Non-LLM, O(1))"]
        HASH["BLAKE2b Keyed Hash + 20-Float Shape Vector"]
        CLK["Dual-Clock Skew + NIC/NPL NTP Health"]
        MEM["Dual-Timescale Delta-CfC + Monotonic Taint"]
        INV["Symbolic Invariant Firewall (INV-001..012 + BFSI)"]
        CONF["Trimmed Conformal Gate (3-Way Deferral)"]
    end

    subgraph COMPLIANCE["Mandatory Indian Outputs (2024-2026)"]
        DAKSH["6-Hr RBI DAKSH + CERT-In Annexure-I Bundle"]
        DPDP["72-Hr DPDP Rule 7 + 1-Yr India Log Vault"]
        IDPIC["DPIP / Smart Registry Privacy-Safe Hash Feed"]
        NCIIPC["NCIIPC SOC Feed (Sec. 70 Protected Systems)"]
        RAAI["RAAI 2026 HITL/HOTL Audit & Cut-Set Explanation"]
    end

    TELEMETRY --> HASH --> CLK --> MEM --> INV --> CONF
    CONF --> DAKSH
    CONF --> DPDP
    CONF --> IDPIC
    CONF --> NCIIPC
    CONF --> RAAI
```

---

## 1. RBI Master Directions & Enforcement Penalties (2024–2026)

### 1.1 Evolution from Legacy Circulars to the July 31, 2026 Consolidated Framework

Prior to July 31, 2026, Indian regulated entities (REs) operated across separate mandates:
1. **Commercial Banks Cyber Security Framework (June 2, 2016)** — `DBS.CO/CSITE/BC.11/33.01.001/2015-16` (Board-approved cyber policy, CSOC, adaptive IR, prompt RBI incident reporting).
2. **Comprehensive Cyber Security Framework for UCBs (December 31, 2019)** — `DoS.CO/CSITE/BC.4083/31.01.052/2019-20` (Graded Approach **Levels I–IV** scaling from DMARC/CBS 2FA at Level I to DLP/VA-PT at Levels II–III and Board ITSC/CISO at Level IV).
3. **Master Direction on IT Governance, Risk, Controls and Assurance Practices, 2023** — `RBI/2023-24/107` (`DoS.CO.CSITEG/SEC.7/31.01.015/2023-24`, issued Nov 7, 2023; effective Apr 1, 2024), covering SCBs (excl. RRBs), SFBs, Payments Banks, Middle/Upper/Top-layer NBFCs, CICs, and AIFIs.
4. **Master Directions on Cyber Resilience and Digital Payment Security Controls for non-bank PSOs** — initially issued Jul 30, 2024; consolidated Nov 5, 2026 under `RBI/DPSS/2026-27/475` (incorporating ATM Switch ASP third-party controls and audit scopes; phased timelines up to Apr 1, 2028 for smaller operators).
5. **Master Direction on Digital Payment Security Controls (Feb 2021)** — `RBI/2020-21/74` (internet/mobile banking, cards, ASLC, device binding, real-time monitoring), refreshed alongside **Authentication Mechanisms Directions (Sep 25, 2025)**.

On **July 31, 2026**, the RBI **repealed** the 2016 CSF and 2023 IT Governance Master Direction and replaced them with **entity-specific, immediate-effect** *Cybersecurity, Technology: Risk, Resilience and Assurance Framework Directions, 2026* (e.g., Commercial Banks `RBI/DoS/2026-27/410`, with parallel editions for UCBs, NBFCs, SFBs/Payments Banks, AIFIs, and CICs). Key binding requirements with **no transition period**:

- **24/7 Tiered CSOC & SIEM Correlation:** Mandatory round-the-clock monitoring with explicit L1 surveillance desks backed by L2/L3 specialists for root-cause analysis, DFIR, threat intelligence, and malware analysis; continuous SIEM log collection and correlation reporting under the **independent CISO** (no reporting line to Head of IT).
- **Audit Trails & Reconstruction:** Chronological records enabling end-to-end transaction lifecycle reconstruction, precise timestamps, unique transaction IDs, and event outcome markers. *An undefined or unapproved log-retention policy itself constitutes an inspection finding.* Institutions commonly align to the IT Act floor (≥ 2 years) while exceeding CERT-In (180 days) and DPDP Rule 6 (1 year).
- **Patch, Vulnerability & EOL/EOS Management:** Continuous monitoring of OEM/CERT-In advisories; documented **emergency patch management** for actively exploited vulnerabilities; mandatory **half-yearly VA** and **annual PT**; formal technology-refresh plans prior to **End-of-Life / End-of-Service (EOL/EOS)**.
- **6-Hour Incident Reporting via DAKSH:** Unusual cybersecurity incidents, confirmed compromises, and customer-impacting unplanned outages must be reported to RBI via the **DAKSH** supervisory platform within **6 hours of detection**.
- **Third-Party / Vendor & Outsourcing Controls:** Strict restriction, logging, and auditing of vendor/third-party access; contractual audit rights and baseline cybersecurity flow-downs; no outsourcing of core regulatory accountability (or core KYC decisions).
- **Reconciliation & DR Drills:** Zero-gap or formally documented reconciliation methodologies across CBS, payment switches, ATM switches, office/suspense accounts, data migrations, and DR failovers; periodic documented BCP/DR drills.
- **Foreign Bank Branches:** Subject to a *"comply or explain"* mechanism for select governance chapters under DoS oversight.

### 1.2 Documented RBI Enforcement & Monetary Penalty Patterns (2024–2026)

Statutory authority derives from **Section 35A**, **Section 47A(1)(c)** read with **Section 46(4)(i)** of the **Banking Regulation Act, 1949**, and **Section 45-L / 45-M** of the **RBI Act, 1934**.

| Institution | Action / Date | Sanction | Verified Deficiency Category | Source Type |
| :--- | :--- | :--- | :--- | :--- |
| **Kotak Mahindra Bank** | Apr 24, 2024 *(lifted Feb 12, 2025)* | **Sec. 35A business ban** (no new online/mobile onboarding; no fresh credit cards) | Consecutive ISE 2022 & 2023 failures: **IT inventory, patch & change mgmt, privileged/user access mgmt, vendor risk mgmt, data security/DLP, DR rigour & drills**, failed CAPs, Apr 15, 2024 CBS outage | Primary RBI Press Release |
| **HDFC Bank** | Sep 2024 | **₹1.00 crore** penalty | Outsourcing financial services risk controls, customer service, deposit/recovery agent directions | Primary RBI Press Release |
| **HDFC Bank** | Aug 2025 *(note)* | *₹1.50 crore (secondary)* | Reported as cyber security, grievance delays, misreporting compliance status, KYC *(unconfirmed against primary order text; verify before formal citation)* | Secondary press |
| **HDFC Bank** | Nov 2025 | **₹91 lakh** penalty (ISE 2024) | Outsourcing controls (agents performing KYC), interest-rate benchmarks, subsidiary activity | Primary bank disclosure / press |
| **ICICI Bank** | May 2025 | **₹97.80 lakh** penalty | **Cyber Security Framework in Banks** (incl. **delayed cyber incident reporting**), KYC, Credit/Debit Card directions | Primary/corroborated penalty coverage |
| **Union Bank of India** | 2026 | **₹95.40 lakh** penalty | Unauthorized electronic banking transactions & **IT automated asset classification** controls | Primary RBI Press Release |
| **Punjab National Bank** | Jul 2024 / Apr 2025 | **₹1.31 crore** / **₹29.60 lakh** | Record preservation (KYC) & statutory loan restrictions (2024); customer-service automated charge controls (2025) | Primary RBI / legal summary |
| **Bharat Co-operative Bank (Mumbai)** | Sep 2025 | **₹3.75 lakh** penalty | Non-compliance with **Reporting of Unusual Cyber Security Incidents** (failure to report unplanned downtime disrupting customers) | Primary RBI Press Release |
| **Makarpura Industrial Estate Co-op Bank** | Sep 2025 | **₹2.00 lakh** penalty | Deficiencies in **UCB Cyber Security Framework** controls | Primary RBI Press Release |
| **Gov. Employees Co-op Bank, Dharwad** | Jul 2025 | **₹1.00 lakh** penalty | Failure to implement mandatory **UCB Cyber Security Framework** controls + KYC | Primary RBI Press Release |

> **Recurring Structural Gap:** Notice how RBI penalties cluster around **six repeatable control failures**: (1) delayed/missed **6-hour DAKSH reporting** (even for outages/downtime), (2) lax **vendor/third-party & privileged access isolation**, (3) unpatched/EOL systems & missing change-impact tests, (4) **reconciliation** breaks across office/suspense accounts & payment switches, (5) weak **log-retention/audit-trail governance**, and (6) missing **real-time EWS/FRM velocity monitoring** on digital rails (UPI/IMPS/AePS).

### 1.3 Direct Gap Mapping: RBI Enforcement vs. Aegis-CTM v0.3

| RBI-Penalized Gap | Current Aegis-CTM v0.3 Coverage | Concrete Gap to Close |
| :--- | :--- | :--- |
| **CSOC Alert Triage & 6-hr DAKSH** | `AlertBundle` (`aegis_ctm/engine.py:82-95`) has `Decision` 3-way deferral, `subgraph_edges`, `hits`, `minimal_cut_entity` | **No automated DAKSH / incident-ticket exporter** with 6-hour SLA countdown or unplanned-downtime (`HEARTBEAT_LOSS`) auto-promotion |
| **Vendor / Third-Party Access** | `OAUTH_APP`, `DELEGATED_NHI_TOKEN`, `INV-010`, `INV-012` (RMM daisy-chaining) | **No explicit `VENDOR_SESSION` / `THIRD_PARTY_ASP` role invariant** separating contractor/MSSP/ASP jump hosts from CBS/Switch production boundaries |
| **Patch / EOL Management** | `EDGE_APPLIANCE`, `TAG_REPOINT`, `SCHEMA_DRIFT` | **No asset EOL/patch-age telemetry field** or rule promoting exploit-pattern hits on EOL/unpatched critical assets (`asset_criticality >= 1.2`) |
| **Privileged Access (PAM)** | `priv_delta`, `ASSUME_ROLE`, `ELEVATE`, `CRED_STORE`, `INV-004` | Missing **break-glass / dual-control / out-of-window PAM invariant** for CBS/ATM-switch administrative actions |
| **Reconciliation Controls** | `BULK_QUERY`, `EXFIL`, `Verb.WRITE` | **Zero accounting/ledger reconciliation primitives** (suspense/office-account mismatch, CBS-vs-NPCI settlement delta, orphan reversal detection) |
| **Log Retention & Audit Trails** | Bounded `O(1)` memory (5.93 MB Micro / 46.34 MB Base / 454.72 MB Fleet) | **In-memory ring buffer is NOT a regulatory log store.** Needs signed, India-resident append-only sink (180d CERT-In / 365d DPDP / ≥2y IT Act) |
| **DR / Outage Resilience** | `Verb.HEARTBEAT_LOSS` + `INV-011` | Needs explicit **DR-failover vs. outage classifier** (distinguishing unscheduled CBS/switch downtime from authorized DR drills to trigger DAKSH) |
| **UPI / IMPS / AePS Velocity** | `swarm_window_sec=30`, `swarm_threshold=8` (`severity.py:102-103`), `churn` | Generic fan-in only — lacks **per-rail transaction velocity, post-credit cash-out ratio, SIM/device-swap cool-off, and ATO inactivity flags** |

---

## 2. CERT-In April 2022 Directions (Actively Enforced 2024–2026)

Issued under **Section 70B(6) of the Information Technology Act, 2000** (`No. 20(3)/2022-CERT-In`, dated **April 28, 2022**), supplemented by **44 FAQs (May 2022)** and reinforced by the **Comprehensive Cyber Security Audit Policy Guidelines v1.0 (July 25, 2025)**. Non-compliance attracts penalties under **Section 70B(7)** (imprisonment up to 1 year and/or fine).

### 2.1 Core Non-Negotiable Mandates

1. **6-Hour Incident Reporting Window:** Clock starts at **detection / notice**, NOT after full root-cause analysis (RCA). May 2022 FAQs explicitly permit filing a *preliminary report* within 6 hours followed by supplementary updates.
   - **Non-Transferability:** Outsourcing SOC/hosting to an MSSP or cloud vendor does **not** transfer the legal reporting or log-retention obligation.
2. **180-Day Rolling Log Retention Within Indian Jurisdiction:** All ICT system logs must be enabled, securely preserved for a rolling **180 days**, and stored **within India** for immediate production to CERT-In. *(Note: DPDP Rules 2025 Rule 6 raises this floor to **1 year** for system/access logs involving personal data!)*
3. **Mandatory NTP Time Synchronization:** All ICT system clocks must synchronize with **NIC** (`National Informatics Centre`) or **NPL** (`National Physical Laboratory`) NTP servers — or internal stratum servers *traceable* to NIC/NPL without deviation — to ensure forensically defensible cross-system correlation.
4. **Annexure II (Mandatory PoC):** Designate and maintain up-to-date Point of Contact details (Name, Designation, Corporate Email, Phone/Mobile).
5. **CERT-In Audit Policy Guidelines v1.0 (July 25, 2025):** Annual audits exclusively via **CERT-In empanelled auditors**, CVSS/EPSS-driven risk scoring, audit evidence/working papers kept within India, final reports submitted within **5 days** of completion.

### 2.2 Annexure I — All 20 Mandatory Reportable Incident Categories Mapped to Aegis-CTM

| # | CERT-In Annexure I Category | Aegis-CTM v0.3 Signal / Invariant | Auto-Map Readiness |
| :---: | :--- | :--- | :---: |
| 1 | Targeted scanning/probing of critical networks | `is_bulk_fanout_or_sweep`, `churn_e`, `S1_WATCH` | Partial (add port/API-enum ratio) |
| 2 | Compromise of critical systems/information | `asset_criticality >= 1.2` + `S3/S4` + `INV-001..012` | High |
| 3 | Unauthorized access to IT systems/data | `INV-004`, `INV-005`, `INV-010`, `AUTH` + `priv_delta` | High |
| 4 | Website defacement / malicious code injection | `WRITE` on web root + `EXT_NET` taint | Medium |
| 5 | Malicious code (virus, ransomware, cryptominer, etc.) | `INV-011` (`BACKUP_OR_EDR_TAMPER`), `STAGING_ARCHIVE` | High |
| 6 | Attacks on critical servers (DB, mail, DNS) & network devices | `EDGE_APPLIANCE`, `DNS_QUERY`, `INV-012` | High |
| 7 | Identity theft, spoofing, phishing | `SESSION_OR_KEY_FORGED`, `DELEGATED_NHI_TOKEN`, `INV-010` | High |
| 8 | DoS / DDoS attacks | Swarm fan-in (`severity.py:140-149`), `deep_budget_per_sec` | Partial (distinguish volumetric DoS) |
| 9 | Attacks on CII / SCADA / OT / wireless | `EDGE_APPLIANCE` + `criticality >= 1.2` | Medium (needs OT/ICS role tags) |
| 10 | Attacks on applications (e-gov / e-commerce) | `Verb.EXFIL`, `BULK_QUERY`, `shape` obfuscation | Medium |
| 11 | **Data breach** | `INV-004`, `INV-010` + `CRED_STORE`/`MEM_OR_LSASS` → egress | High *(also triggers DPDP Rule 7)* |
| 12 | **Data leak** | `is_log_sink_or_stdout` + `INV-009` | High |
| 13 | Attacks on IoT devices & associated systems | Micro tier (5.93 MB) edge deployment | Medium |
| 14 | **Attacks affecting digital payment systems** | **GAP — requires payment-rail domain schema (`UPI/IMPS/AePS`)** | **Low (P0 gap)** |
| 15 | Attacks through malicious mobile apps | No mobile RASP/sideload telemetry converter yet | Low |
| 16 | Fake mobile apps | External threat-intel feed required | Out of inline scope |
| 17 | Unauthorized access to social media accounts | `OAUTH_APP` / `DELEGATE_OAUTH` (partial) | Low |
| 18 | Attacks on cloud computing systems | `convert_cloudtrail_record`, `INV-009`, `INV-010` | High |
| 19 | Big Data / blockchain / virtual assets / robotics / drones | Generic `EntityType` mapping only | Low |
| 20 | **Attacks on AI / ML systems** | `AI_AGENT`, `TOOL_MCP`, `MEMORY_STORE`, `RULES_CONFIG`, `LLM_GATEWAY`, `INV-006/007/008`, anti-line-jumping `shape` | **Very High (Unique strength)** |

### 2.3 Mandatory Incident Report Fields & Auto-Export Mapping

Standard CERT-In report submission (`incident@cert-in.org.in` / portal):

1. **Org & PoC Details:** Entity name, sector (BFSI), address, designated PoC (name, title, phone, mobile, official email). *(Static config manifest.)*
2. **Timeline:** Timestamp of occurrence, timestamp of detection, timestamp of reporting (ISO-8601 IST `+05:30` / UTC with NIC/NPL sync assertion).
3. **Incident Category:** One or more of the **20 Annexure-I codes** (deterministically mapped from `InvariantHit` + `Domain`).
4. **Affected Systems:** IP, hostname, domain, OS/version, hardware model, criticality flag, physical/logical location, ISP. *(Note: **Zero-PII tension** — Aegis-CTM hashes entity keys with `blake2b(digest_size=8)`! The exporter must resolve internal `key_hash` → asset inventory **only inside the bank's India-resident KMS/asset-CMDB vault** at incident-export time, never inside the ML core!)*
5. **Symptoms & IoCs:** Observed symptoms, attacker IPs, hashes, URLs, headers — populated from `subgraph_edges` (5–20 high-QoA nodes) + local vault lookup.
6. **Impact Assessment:** Data breach/leak classification, estimated record count, customer/payment service impact, downtime duration.
7. **Containment & Status:** Actions taken (e.g., `minimal_cut_entity` isolation, token revocation), current state (`active` / `contained` / `resolved`).

### 2.4 Critical Interaction: NIC/NPL NTP Sync vs. Aegis-CTM's Dual-Clock Skew Detector

Aegis-CTM computes dual-clock skew on every event (`aegis_ctm/schema.py:256-259`):
```python
@property
def clock_skew_sec(self) -> float:
    if self.ingest_time is None:
        return 0.0
    return self.ingest_time - self.timestamp
```
And enforces monotonic timestamps inside `SeverityAdaptiveController` (`aegis_ctm/severity.py:4-9`, `aegis_ctm/engine.py:153,200`) to defeat clock-rollback evasion (`t=0` resetting `S3_HIGH → S0_AMBIENT`), outputting `clock_skew_flag`.

**Regulatory + Adversarial Insight:**
1. **Conflated Signals:** Without NTP health metadata, `clock_skew_sec` cannot distinguish (a) **legitimate queue/batch ingestion lag** (`ingest_time >> timestamp`), (b) **uncompliant clock drift** violating CERT-In NIC/NPL NTP sync (operational compliance defect!), or (c) **adversarial timestamp forgery / rollback** (`timestamp > ingest_time` or `timestamp < state.last_time`).
2. **Audit Defense Value:** If Aegis-CTM attaches a signed `ntp_sync_status` tuple `(stratum, source_id, offset_ms, max_error_ms)` traceable to NIC/NPL on every telemetry batch:
   - It **proves continuous CERT-In NTP compliance** during annual empanelled audits.
   - It lets `severity.py` emit **distinct flags**: `ntp_drift_compliance_alert` (ops/audit ticket) vs. `clock_tamper_security_flag` (potential anti-forensic attacker activity).
   - It ensures the 6-hour CERT-In/DAKSH reporting timer (`detection_time`) and event timeline are **forensically court-admissible** (Sec. 63, Bharatiya Sakshya Adhiniyam / legacy Sec. 65B Evidence Act).

---

## 3. NPCI, RBIH (`MuleHunter.ai`, DPIP/IDPIC) & Payment-Rail Controls (2024–2026)

### 3.1 `MuleHunter.ai`, DPIP & IDPIC Architecture

India is shifting payment-fraud defense from **isolated bank silos** to **synchronized Digital Public Infrastructure (DPI)**:

- **`MuleHunter.ai` (RBIH):** AI/ML account-scoring engine deployed across **30+ major commercial banks** (31+ reported) and expanding into **RRBs and UCBs** to eliminate weak-link mule accounts. Replaces legacy static rule engines (which suffered high false positives, reported up to ~40%, and severe alert fatigue) with:
  - **Transaction-level behavioral features:** Rapid cash-out post-credit, immediate velocity spikes, micro-deposit probing followed by bulk sweeps, odd-hour operating bursts.
  - **Graph & network features:** Multi-hop fan-in/fan-out layering rings, shared latent denominators (device fingerprint, IP metadata, secondary layering loops).
  - **KYC-vs-behavior mismatch:** Declared income/occupation profile diverging sharply from sudden transactional volume.
  - **Ranked probability output + human discretion:** Returns prioritized risk scores; **final account-freeze decisions remain with the bank's enhanced due diligence (EDD)** — protecting genuine users and aligning with *Rajesh Agarwal* natural-justice norms.
  - **Label feedback loop:** Incorporates external intelligence including the **I4C Suspect Registry** / National Cyber Crime Reporting Portal (1930 helpline).
- **Digital Payments Intelligence Platform (DPIP) & Smart Registry:** Centralized real-time cross-institution fraud signaling network designed by RBIH.
  - **Privacy-Preserving Matching:** Participating banks **cryptographically hash** sensitive identifiers (phone numbers, account IDs, handles) *inside the originating bank* using a standardized agreed protocol **before** sending them to the central **Smart Registry**. Cross-bank matching runs strictly on fixed-length non-reversible digests without exposing plaintext PII to the utility or peer institutions.
- **IDPIC (Indian Digital Payment Intelligence Corporation):** Incorporated in **October 2025** as a **Section 8 not-for-profit** entity by a financial consortium under joint **RBI + Department of Financial Services (DFS)** oversight to operate DPIP neutrally at national scale.

### 3.2 NPCI & RBI Real-Time Payment Controls (UPI · IMPS · AePS · RBA)

| Rail / Framework | Reference / Date | Key Mandated Controls |
| :--- | :--- | :--- |
| **UPI API Throttling & Anti-Enumeration** | `NPCI/UPI/OC/215A/2025-26` + **Sep 2026 UPI Consolidated Circular** | Strict TPS moderation; no batching of financial/non-financial APIs; **Balance Enquiry ≤ 50/app/customer/24h**; strict caps on **List Account** & **List Keys** (e.g., once/PSP/day for public keys) to defeat phone-number enumeration; 15 s *Request/Response Pay* TAT |
| **UPI Device/SIM Binding & RASP** | NPCI Mobile App Security & UPI InfoSec Compliance Frameworks | Cryptographic binding of mobile number + device hardware + SIM slot; **RASP** blocking rooted/jailbroken devices, root-cloaking, and sideloaded APKs; **annual CERT-In empanelled audit** |
| **UPI Circle / Delegated Payments** | `OC 201` + 2025–2026 updates | "Full Delegation" caps (up to ₹5,000/tx, ₹15,000/mo without secondary PIN) requiring dual-party monitoring & risk registry checks against mule abuse |
| **UPI P2P Collect & Cool-Off** | NPCI FRM directives | Restrictions on unsolicited P2P collect requests; **cool-off / step-up monitoring** after new registration, device change, or SIM swap before high-velocity outflows |
| **IMPS Controls** | NPCI IMPS guidelines | Mandatory 2FA, real-time velocity checks, *Return Reversal Confirmations (RRC)* for tracing misdirected/fraudulent fund flows |
| **AePS (Touchpoint Operators)** | `RBI/2025-26/63` (`CO.DPSS.POLC.No.S339/02-01-001/2025-26`, Jun 27, 2025; **eff. Jan 1, 2026**) | Full CDD/KYC for ATOs; **mandatory fresh re-KYC after 3 months of inactivity**; UIDAI-certified L0/L1 biometric device whitelisting; **real-time velocity/geo monitoring integrated into EFRMS & SIEM** |
| **Risk-Based Authentication (RBA)** | RBI *Authentication Mechanisms for Digital Payment Transactions* (Sep 25, 2025; **eff. Apr 1, 2026**; cross-border CNP **Oct 1, 2026**) | Retains 2FA with **≥1 dynamic transaction-bound factor**; moves beyond SMS OTP to behavioral/device/location/velocity **RBA**; BIN registration for cross-border CNP |
| **Fraud Risk Mgmt & EWS** | RBI Master Directions (Jul 15, 2024) | Automated **EWS → RFA** integrated with CBS; analytics & market intelligence units; natural-justice notice/hearing before formal fraud tagging |

### 3.3 Why Aegis-CTM Complements `MuleHunter.ai` & DPIP — and What Features Are Missing

Aegis-CTM's **entity-indexed dual-timescale Delta-CfC memory** + **monotonic causal taint** + **top-$K$ subgraph attribution** is naturally suited for **online, sub-millisecond mule-flow & cyber-fraud convergence** (connecting *account takeover/SIM-swap/phishing/RMM session* directly to *UPI/IMPS/AePS cash-out*). However, v0.3 currently lacks explicit **payment-rail causal features**:

1. **Rapid Pass-Through / Dwell Ratio:** `outflow_amount / inflow_amount` within `Δt ∈ {60s, 10m, 1h}` (signature of Layer-1/Layer-2 mules).
2. **Fan-In → Fan-Out Hub Score:** Extending `severity.py`'s existing `recent_sources` fan-in counter with a paired bounded `recent_dests` fan-out counter + **micro-probe-then-sweep** shape detector.
3. **Post-Event Cool-Off Taint:** New taint flag for `SIM_SWAP` / `DEVICE_CHANGE` / `NEW_BENEFICIARY` / `ATO_REACTIVATED_AFTER_90D` decaying over RBI/NPCI cool-off windows so any high-velocity egress during cool-off escalates to RBA step-up.
4. **DPIP Smart Registry Hash Adapter:** Pluggable export interface matching IDPIC's standardized cross-bank hashing protocol (separate from internal BLAKE2b keys!).
5. **API Enumeration / Throttling Telemetry:** Detecting `List Account` / `Balance Enquiry` bursts approaching NPCI's 50/day cap.

---

## 4. NCIIPC Protected Systems (CII) + DPDP Act 2023 & Rules 2025

### 4.1 NCIIPC & Critical Information Infrastructure (Sec. 70 / 70A, IT Act 2000)

Under **Section 70 of the IT Act, 2000**, the Government of India (via **DFS / Ministry of Finance**, coordinating with RBI & **NCIIPC** under Sec. 70A) gazette-notifies critical BFSI computer resources — e.g., **Core Banking Systems (CBS), RTGS/NEFT/UPI switches, settlement clearing engines** — as **"Protected Systems"**.

Mandatory BFSI compliance controls:
- **Documented Network Architecture & Asset Inventory:** Complete hardware/software inventory and resilient network boundary diagrams mapped directly to Protected Systems.
- **Authorized Personnel Access Reviews:** Formalized list of authorized personnel reviewed **at least annually** (or dynamically via ISMS/PAM).
- **Vulnerability, Threat & Risk (VTR) Assessment:** Conducted **annually** AND **mandatorily after every significant system change/upgrade**, reported to the Information Security Steering Committee.
- **Cyber Crisis Management Plan (CCMP):** Maintained in coordination with NCIIPC for severe/state-sponsored incidents.
- **Mandatory SOC Log/Intel Sharing with NCIIPC:** CISO must establish structured SOC feeds sharing unauthorized-access and malicious-activity telemetry with NCIIPC.
- **NCIIPC Audit SOP:** Audits strictly per NCIIPC SOP via approved government or CERT-In empanelled auditors.
- **Third-Party Boundary Isolation:** Downstream vendor/cloud/fintech perimeters must not expose Protected Systems.

### 4.2 DPDP Act, 2023 & DPDP Rules, 2025 (Notified Nov 13–14, 2025)

| Provision | Requirement | Enforcement / Penalty |
| :--- | :--- | :--- |
| **Phased Timeline** | DPBI constituted immediately (Nov 2025); substantive duties (notices, consent, safeguards, breach reporting) take full effect **May 13, 2027** | 18-month transition from Nov 2025 notification |
| **Rule 6 (Sec. 8(5))** | **Reasonable Security Safeguards** — encryption, masking, access control, backups, continuous monitoring, and **minimum 1-year system & access log retention** | Up to **₹250 crore** per breach |
| **Rule 7 (Sec. 8(6))** | **Personal Data Breach Notification** — notify Data Principals without undue delay + initial notice to DPBI + **detailed report within 72 hours** of awareness | Up to **₹200 crore** |
| **Sec. 9** | Additional obligations for children's personal data | Up to **₹200 crore** |
| **Sec. 16(2) & Sec. 38** | Cross-border transfers restricted only by govt blacklist **EXCEPT stricter sectoral laws prevail** — preserving RBI's **Apr 6, 2018 Payment Data Localization Circular** (`RBI/2017-18/153`, `DPSS.CO.OD No. 2785/06.08.005/2017-2018`): *end-to-end payment data must reside exclusively in India; foreign-leg copies deleted abroad within 24h / 1 business day* | Dual RBI + DPDP enforcement |
| **Anonymization vs. Pseudonymization** | **Pseudonymized data** (re-identifiable via separate keys/tables) **REMAINS Personal Data** under DPDP! Only **irreversibly anonymized** data falls outside DPDP scope | Critical design boundary for ML pipelines |

### 4.3 Honest Compliance Strength & Caveat: Why Aegis-CTM Excels for DPDP + FREE-AI/RAAI

| Architectural Property | Aegis-CTM v0.3 Implementation | Regulatory Advantage | Honest Legal Caveat to Engineer Around |
| :--- | :--- | :--- | :--- |
| **Zero-PII Entity Hashing** | `stable_hash64(text)` via `hashlib.blake2b(..., digest_size=8)` (`converters.py:46-48`) | ML core never stores raw names, PAN, Aadhaar, mobile numbers, account IDs, or email bodies — radical **data minimization** | **Unsalted BLAKE2b of low-entropy IDs (10-digit phone, PAN, sequential acct ID) is reversible by brute force → legally *pseudonymized*, NOT anonymized!** Fix: mandatory **tenant-specific keyed BLAKE2b-256 (HSM-backed secret pepper)** + truncate/bucket safely, keeping key strictly inside India vault |
| **20-Float Numeric Shape Vectors** | `extract_shape_features()` (`converters.py:59-98`): entropy, lengths, char ratios, ANSI/Unicode/base64 densities | **Irreversibly non-reconstructive** structural features — genuinely minimizes DPDP exposure, zero PII leakage in model weights, immune to prompt injection | Never log raw command-line/payload text into training JSONL outside the encrypted India-resident forensic vault |
| **Non-LLM Sub-Quadratic Core** | JEPA + Delta-CfC + Symbolic Firewall (Micro 5.93 MB, Base 46.34 MB, Fleet 454.72 MB) | **100% India on-prem / sovereign edge deployable** (zero foreign LLM API egress — satisfies RBI 2018 localization + DPDP Sec. 16(2) automatically!) | Model checkpoints + training datasets must still remain inside Indian region boundaries |
| **Explainability ("Understandable by Design")** | `AlertBundle` returns deterministic `hits` (`INV-001..012`), 5–20 edge `subgraph_edges`, `minimal_cut_entity`, `anticipated_next_steps`, calibrated `p_value`, `firewall_blocked_update` | Directly satisfies **RBI FREE-AI (Aug 2025)** *"Understandable by Design"* & **RAAI 2026 (Dec 2026)** principal-factor explanations + audit traceability — vastly stronger than opaque LLM/GNN black boxes | Add **human-readable reason-code serializer** mapping internal hashes/bits to regulator/customer-safe factor summaries |
| **Human-in-the-Loop (HITL / HOTL / HIC)** | 3-way conformal deferral (`AUTO_CLOSE` / enrich / contain), hard symbolic floor, `freeze_baseline_update` poisoning guard | Naturally maps to **RAAI 2026**: `S0–S1` = HOTL monitoring; `S2–S3` = HITL analyst review before account/access restriction; `S4` = HIC emergency kill-switch + CISO override. Zero "rubber-stamp" automation! | Enforce **immutable analyst-override audit log** (who overrode, timestamp, rationale) retained ≥ 1 year (DPDP Rule 6) / ≥ 2 years (IT Act) |

---

## 5. Top 8 Regulatory-Aligned Optimizations for Aegis-CTM

Prioritized by **regulatory penalty exposure × engineering ROI × architectural minimality** (preserving Aegis-CTM's $O(1)$ per-event, non-LLM, bounded-memory design):

1. **P0 — Dual-SLA Regulatory Evidence-Bundle Exporter (`aegis_ctm/compliance.py` [new])**
   - Generates deterministic, signed JSON bundles for: (a) **RBI DAKSH & CERT-In Annexure-I** (**6-hour** SLA countdown, auto-mapped to Categories 1–20, preliminary vs. supplementary flag, unplanned outage `HEARTBEAT_LOSS` auto-escalation), (b) **DPDP Rule 7** (**72-hour** DPBI detailed report when `CRED_STORE`/`MEM_OR_LSASS` + egress triggers personal-data breach), and (c) **NCIIPC SOC alert feed** for tagged Protected Systems.
   - Performs `key_hash` → asset/CMDB reverse lookup **strictly inside the bank's India-resident vault layer**, never in the ML core.

2. **P0 — Keyed BLAKE2b-256 + DPIP Smart Registry Dual-Hash Adapter (`aegis_ctm/converters.py`)**
   - Upgrade `stable_hash64()` from unkeyed 64-bit BLAKE2b (birthday collision at `~2^32`, brute-forceable for Indian mobile/PAN/account IDs) to **keyed BLAKE2b-256** (truncated to 128-bit internal slot key if needed, pepper held in India HSM/KMS) so DPDP Rule 6 safeguards are defensible.
   - Add a separate pluggable **`dpip_hash_adapter`** generating standardized IDPIC Smart Registry cross-bank digests *strictly at export time* without weakening internal domain separation.

3. **P0 — India-Resident Append-Only Log Vault & Retention Tiering (Deployment Spec + Sink Interface)**
   - Explicitly separate Aegis-CTM's bounded in-memory state (5.93–454.72 MB) from an **append-only, WORM-signed, India-resident audit sink** implementing tiered retention: **180 days** hot/warm (CERT-In 2022), **365 days** system/access/override logs (DPDP Rule 6, 2025), and **≥ 2 years** (IT Act / RBI audit-trail policy), plus **automated retention-policy attestation header** for IS audits.

4. **P1 — NIC/NPL NTP Sync Health Telemetry & Split Clock-Skew Flags (`aegis_ctm/schema.py`, `severity.py`)**
   - Add optional `ntp_sync_meta = (stratum, source_id, offset_ms)` to event batch context. Split `clock_skew_flag` into **(a) `ntp_drift_compliance_flag`** (CERT-In NIC/NPL audit defect) vs. **(b) `clock_tamper_security_flag`** (backward/future-dated adversarial rollback evasion), preventing normal drift from masking anti-forensic tampering.

5. **P1 — Payment-Rail & `MuleHunter`-Compatible Causal Flow Features (`aegis_ctm/schema.py`, `memory.py`, `severity.py`)**
   - Add an optional `PAYMENT_RAIL` converter (`UPI` / `IMPS` / `AePS`) tracking bounded $O(1)$ per-account signals: **pass-through cash-out ratio** (`out/in` within 60s/10m/1h), paired **fan-out counter** complementing `recent_sources` fan-in, **micro-probe-then-sweep** shape, **API enumeration rate** (NPCI `Balance Enquiry ≤ 50/day`, `List Account` caps), and **cool-off taint** (`SIM_SWAP`, `DEVICE_CHANGE`, `ATO_INACTIVE_90D`) for RBI's Sep 2025 **RBA** mandate and Jan 2026 **AePS** circular.

6. **P1 — Vendor / Third-Party ASP, PAM Break-Glass & EOL Invariants (`aegis_ctm/invariants.py`)**
   - Add **3 compact BFSI symbolic invariants** directly targeting Kotak/ICICI/UCB penalty drivers:
     - **`INV-013` (Vendor / Third-Party Isolation):** Flags `THIRD_PARTY_ASP`/`VENDOR_SESSION` accessing Protected System (`CBS`/`SWITCH`) outside approved ticket/jump-host boundary or retaining standing privilege.
     - **`INV-014` (PAM / Break-Glass & EOL Risk):** Elevates severity on `priv_delta` / `AUTH` without dual-control marker or exploit shapes hitting **EOL/EOS or >SLA-unpatched** critical assets.
     - **`INV-015` (Reconciliation & Unplanned Outage):** Detects abnormal ledger/office-account/switch reconciliation delta spikes (`RECON_MISMATCH`) and sustained `HEARTBEAT_LOSS` distinguishing unscheduled outages from authorized DR drills (auto-triggering 6-hr DAKSH triage).

7. **P2 — RAAI 2026 HITL/HOTL/HIC Policy Binding & Reason-Code Explainer (`aegis_ctm/engine.py`)**
   - Bind `SeverityTier` explicitly to RBI's Dec 2026 **RAAI** oversight tiers (`S0–S1` = HOTL, `S2–S3` = HITL required before freeze/containment, `S4` = HIC emergency kill-switch + CISO override).
   - Emit deterministic, plain-language **principal-factor reason codes** (supporting *Rajesh Agarwal* natural-justice notices & customer explanations) plus **immutable human-override logs**.

8. **P2 — CERT-In v1.0 & NCIIPC Continuous Audit Self-Attestation (`scripts/export_compliance_report.py` [new])**
   - Emit quarterly/annual machine-readable readiness artifacts for **CERT-In empanelled auditors** (July 2025 Guidelines v1.0) and **NCIIPC VTR/SOP audits**: active invariant catalog (`INV-001..015`), conformal calibration stability/FPR bounds, model-drift (`erank`/energy) history, NTP sync uptime, retention-tier watermark, and change-triggered re-validation records (satisfying NCIIPC's mandatory post-change VTR rule).

---

## References (Primary Official Issuances & Corroborating Analyses)

### Primary Regulatory & Official Sources
1. **RBI** — *Cyber Security Framework in Banks*, `DBS.CO/CSITE/BC.11/33.01.001/2015-16` (Jun 2, 2016) — *superseded Jul 31, 2026*.
2. **RBI** — *Storage of Payment System Data*, `RBI/2017-18/153`, `DPSS.CO.OD No. 2785/06.08.005/2017-2018` (Apr 6, 2018) & FAQs.
3. **RBI** — *Comprehensive Cyber Security Framework for Primary (Urban) Cooperative Banks (UCBs) – A Graded Approach*, `DoS.CO/CSITE/BC.4083/31.01.052/2019-20` (Dec 31, 2019).
4. **RBI** — *Master Direction on Digital Payment Security Controls*, `RBI/2020-21/74` (Feb 2021).
5. **RBI** — *Master Direction on Information Technology Governance, Risk, Controls and Assurance Practices, 2023*, `RBI/2023-24/107`, `DoS.CO.CSITEG/SEC.7/31.01.015/2023-24` (Nov 7, 2023; eff. Apr 1, 2024; *repealed Jul 31, 2026*).
6. **RBI** — *Press Release: Action against Kotak Mahindra Bank Ltd. under Section 35A of Banking Regulation Act, 1949* (Apr 24, 2024) & *Lifting of Restrictions* (Feb 12, 2025).
7. **RBI** — *Master Directions on Fraud Risk Management in Commercial Banks / Cooperative Banks / NBFCs* (Jul 15, 2024).
8. **RBI** — *Master Directions on Cyber Resilience and Digital Payment Security Controls for non-bank PSOs* (Jul 30, 2024); consolidated as `RBI/DPSS/2026-27/475` (Nov 5, 2026).
9. **RBI** — *Aadhaar Enabled Payment System – Due Diligence of AePS Touchpoint Operators*, `RBI/2025-26/63`, `CO.DPSS.POLC.No.S339/02-01-001/2025-2026` (Jun 27, 2025; eff. Jan 1, 2026).
10. **RBI** — *Report of the Committee on Framework for Responsible and Ethical Enablement of Artificial Intelligence (FREE-AI)* (Aug 13, 2025).
11. **RBI** — *Authentication Mechanisms for Digital Payment Transactions Directions* (Sep 25, 2025; domestic eff. Apr 1, 2026; cross-border Oct 1, 2026).
12. **RBI** — *Cybersecurity, Technology: Risk, Resilience and Assurance Framework Directions, 2026* (Jul 31, 2026 — incl. Commercial Banks `RBI/DoS/2026-27/410` and parallel UCB, NBFC, SFB/PB, AIFI, CIC Directions).
13. **RBI** — *Guidance on Responsible Adoption of Artificial Intelligence (RAAI) in the Financial Sector, 2026* (Dec 10, 2026).
14. **RBI** — Monetary penalty press releases: HDFC Bank (Sep 2024, ₹1.00 Cr), PNB (Jul 2024, ₹1.31 Cr; Apr 2025, ₹29.60 lakh), ICICI Bank (May 2025, ₹97.80 lakh), Gov. Employees Co-op Bank Dharwad (Jul 2025, ₹1 lakh), Bharat Co-op Bank Mumbai (Sep 2025, ₹3.75 lakh), Makarpura Industrial Estate Co-op Bank (Sep 2025, ₹2 lakh), Union Bank of India (2026, ₹95.40 lakh).
15. **CERT-In** — *Directions under sub-section (6) of section 70B of the IT Act, 2000*, `No. 20(3)/2022-CERT-In` (Apr 28, 2022) & *FAQs* (May 2022, PIB).
16. **CERT-In** — *Comprehensive Cyber Security Audit Policy Guidelines v1.0* (Jul 25, 2025).
17. **NPCI** — *UPI Operating Circulars*: `OC 201` (UPI Circle), `NPCI/UPI/OC/215A/2025-26` (API throttling & usage), *UPI Consolidated Circular* (Sep 2026), *Mobile Application Security & UPI InfoSec Compliance Frameworks*.
18. **RBIH / PIB / DFS** — *MuleHunter.ai*, *Digital Payments Intelligence Platform (DPIP) & Smart Registry*, and *Indian Digital Payment Intelligence Corporation (IDPIC)* (Oct 2025).
19. **MeitY / Parliament of India** — *Digital Personal Data Protection Act, 2023* (Sec. 4, 8, 9, 16, 33, 38 & Schedule) & *DPDP Rules, 2025* (notified Nov 13–14, 2025; Rule 6, Rule 7; full substantive compliance May 13, 2027).
20. **NCIIPC / MeitY / DFS** — *IT Act, 2000 Sec. 70 & 70A*, Protected Systems Guidelines, VTR & Audit SOP for CII.

### Legal, Big-4 & Industry Corroboration
- **KPMG India**, **PwC India**, **EY India** — analyses on RBI 2026 Cybersecurity Directions, FREE-AI / RAAI 2026, AePS Jan 2026 due diligence, non-bank PSO Directions, and DPDP Rules 2025 compliance timelines.
- **AZB & Partners**, **Khaitan & Co**, **Trilegal**, **ELP**, **DSCI**, **NASSCOM** — legal interpretations of DPDP Rules 2025 (anonymization vs. pseudonymization), RBI Sep 2025 RBA Directions, RBI Jul 2024 Fraud Risk Management (*Rajesh Agarwal* natural justice), and CERT-In 2022 Directions.
- **Business Standard**, **ET BFSI / Economic Times**, **NDTV Profit**, **SCC Online** — corroborating enforcement coverage and `MuleHunter.ai` adoption reporting.
