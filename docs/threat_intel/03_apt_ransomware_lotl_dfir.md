# 03 — 2025–2026 Threat Intelligence: Ransomware, Hypervisors, Nation-State APTs, LOTL, Infostealers & DFIR Timelines

> **Purpose:** Empirical threat-intelligence grounding for **Aegis-CTM** (*Causal Test-Time-Memory JEPA*). Synthesizes verified 2025–2026 real-world incidents, joint government advisories (CISA/FBI/NSA/NCSC/ACSC/CCCS/Europol), and major DFIR research (Mandiant M-Trends 2025/2026, CrowdStrike Global Threat Report 2025/2026, Palo Alto Unit 42 GIRR 2026, The DFIR Report, Sophos State of Ransomware 2025, Huntress, Rapid7, Cisco Talos, ESET, Check Point, Elastic, Sysdig, Sekoia, Fortinet, Broadcom/Symantec, SentinelLabs, Google GTIG, Microsoft Threat Intelligence).
>
> **Scope Rule:** Only facts, metrics, CVEs, advisory IDs, and case-study timelines verified in primary vendor/agency disclosures are included. All Aegis-CTM architectural mappings reference the live repository contracts in [aegis_ctm/schema.py](../aegis_ctm/schema.py), [aegis_ctm/invariants.py](../aegis_ctm/invariants.py), and [03_architecture_spec.md](03_architecture_spec.md).

---

## Executive Velocity Snapshot (Why Legacy Windows & Static Models Fail)

Modern intrusions follow a **bimodal time distribution**: sub-minute automated handoffs and <2-hour extortion breakouts at one pole, and 4-to-12+ month stealth pre-positioning/insider dwell at the other.

| Metric | 2024–2025 Baseline | 2025–2026 Shift | Primary Source |
| :--- | :--- | :--- | :--- |
| **Global median dwell time** | 11 days (up from 10d in 2023; 5d adversary-notified, 10d internal, 26d external) | **14 days** (espionage & DPRK IT workers skew sharply higher: **122-day median**) | [Mandiant M-Trends 2025](https://cloud.google.com/security/resources/m-trends) / M-Trends 2026 |
| **Initial access → secondary group handoff** | >8 hours (2022 baseline) | **22 seconds** median (automated/pre-staged IAB delivery) | Mandiant M-Trends 2026 |
| **Leading ransomware initial vector** | Prior compromise: 15% | **Prior compromise: 30%** (2× YoY); exploits **32%** overall (33% in M-Trends 2025) | Mandiant M-Trends 2025 / 2026 |
| **Average eCrime breakout time** | 48 min (down from 62 min) | **29 min** (65% faster YoY) | CrowdStrike GTR 2025 / 2026 |
| **Fastest recorded eCrime breakout** | 51 seconds | **27 seconds** | CrowdStrike GTR 2025 / 2026 |
| **Malware-free detections** | 79% | **82%** (hands-on-keyboard, valid creds, LOTL) | CrowdStrike GTR 2025 / 2026 |
| **Vishing surge** | **+442%** (H1 → H2 2024) | Sustained across helpdesk/SaaS/OAuth campaigns | CrowdStrike GTR 2025 |
| **Fastest-quartile time to exfiltration** | 285 min (4.75 hr) | **72 min (1.2 hr)** (~4× faster); **22%** exfiltrate in **<1 hr** (vs. 19%) | Unit 42 GIRR 2026 |
| **Identity weakness involvement** | — | **~90%** of IR investigations; **99%** of cloud identities hold unused/excessive perms (≥60d) | Unit 42 GIRR 2026 |
| **Ransomware root cause (tech)** | — | Exploits **29%**, phishing **21%**, compromised creds **21%**; unknown gaps **40%** | Sophos State of Ransomware 2025 |
| **Backup restoration rate** | 6-year decline | **49%–54%** restore via backups; **38%** paid *more* than initial demand due to failed backups | Sophos State of Ransomware 2025 |
| **Ransomware economics** | Mean recovery $2.73M | Median demand **$1.20M** (-56% YoY); mean payment **~$1M**; mean recovery **$1.53M** (-44%) | Sophos State of Ransomware 2025 |
| **RMM abuse in tactical IR** | Baseline | **~277% YoY surge**; present in **24%–40%** of tactical IR cases | Huntress / Rapid7 2025–2026 |

**Core Takeaway:** A fixed sliding window (e.g., 5–60 min) misses 122-day DPRK insider dwell and 30%-share prior compromises; a static daily batch misses 22-second IAB handoffs, 27-second lateral breakouts, and 72-minute exfiltration sprints.

---

## 1. Ransomware, Pure Extortion, Hypervisor/Backup Destruction, BYOVD & RMM Abuse

### 1.1 Strategic Shift: "Recovery Denial" & Pure Extortion
1. **Recovery Deadlock (M-Trends 2026):** Operators prioritize destroying recovery planes—backup catalogs (Veeam), VSS/shadow copies, identity providers, and hypervisor management planes—before or instead of guest-OS file encryption, eliminating restore viability.
2. **Pure Extortion Without Encryption:** High-scale extortion bypasses EDR file-encryption heuristics altogether by stealing SaaS/ERP data via zero-days or OAuth API tokens and emailing executives directly using infostealer-sourced credentials.

### 1.2 Major 2025–2026 Syndicates & Campaigns

#### Scattered Spider (`UNC3944` / Octo Tempest / Muddled Libra) + ShinyHunters (`UNC6040`) + `UNC6395` + DragonForce
- **Timeline & Victims (April–July 2025):** Targeted UK retail (**Marks & Spencer**, **Co-op** around Easter/April 2025; M&S suffered payment and click-and-collect disruption), aviation (**Qantas**), insurance, and enterprise SaaS. CISA, FBI, NCSC, ACSC, and CCCS updated their joint advisory on **July 29, 2025**, confirming adoption of **DragonForce** ransomware alongside double extortion.
- **Helpdesk Vishing → Okta/IdP Takeover:** Native English-speaking operators (tied to "The Com") call internal or outsourced IT helpdesks using OSINT PII to trigger password resets and new MFA device enrollments on Okta / Entra ID, bypassing push/SMS MFA without malware.
- **Salesforce / OAuth Connected-App Campaign (`UNC6040`):** Vishing tricked employees into authorizing malicious OAuth **Connected Apps** (disguised as Salesforce Data Loader) to harvest OAuth tokens and bulk-exfiltrate CRM data via APIs, bypassing MFA.
- **Third-Party OAuth Supply Chain (`UNC6395` → Salesloft Drift):** Compromised **Salesloft Drift** OAuth tokens were abused as a pivot into hundreds of downstream customer **Salesforce** tenants (and adjacent Google Workspace integrations / cloud keys), triggering an FBI Flash Alert and Google GTIG advisory. Collaborations/co-branding with **ShinyHunters** (`UNC6240`) drove pure data-theft extortion.

#### Akira (`Storm-1567` / Howling Scorpius / Punk Spider / Gold Sahara)
- **CISA Joint Advisory `AA24-109A` (major update November 13, 2025):** Over **$244M USD** extorted globally; code lineage to Conti. Deploys C++ Akira, Rust-based **Megazord** (`.powerranges`), and **`Akira_v2`** interchangeably.
- **Edge & Backup Initial Access:**
  - **SonicWall VPN:** `CVE-2024-40766` (improper access control; occasionally bypassing MFA gaps / legacy local accounts).
  - **Veeam Backup & Replication:** `CVE-2023-27532` and `CVE-2024-40711` (CVSS 9.8 unauthenticated deserialization RCE) to hijack backup servers, extract credentials, and destroy recovery points.
  - **Cisco Edge/VPN:** `CVE-2023-20269`, `CVE-2024-37085`.
- **Hypervisor Expansion (2025 Milestone):** Beyond Windows and **VMware ESXi**, the Nov 2025 advisory documented Akira expanding to **Nutanix Acropolis Hypervisor (AHV)** to encrypt VM disk files directly.

#### Qilin (Agenda)
- Multi-platform custom lockers (Windows + Linux/ESXi) paired with automated AD reconnaissance, PsExec lateral movement, and BYOVD kernel memory abuse (specifically **`ThrottleStop` / `rwdrv.sys`**) to terminate EDR agents prior to encryption.

#### Cl0p (`FIN11` / Graceful Spider) — Pure Extortion via Zero-Day Enterprise Apps
- **Oracle E-Business Suite (EBS) Zero-Day Campaign (Aug–Oct 2025):**
  - **`CVE-2025-61882`** (CVSS 9.8, unauthenticated RCE via BI Publisher integration / `SyncServlet` SSRF + XSLT/template injection abusing `TemplatePreviewPG` to plant malicious XSL into DB). Exploited in the wild since at least August 2025 (suspicious activity from July 2025) before Oracle's October 2025 emergency patches.
  - **`CVE-2025-61884`** (Oracle Configurator Runtime UI, EBS 12.2.3–12.2.14, patched Oct 2025).
  - **Custom Java Tooling (Mandiant / GTIG):** `GOLDVEIN.JAVA` downloader (mimics TLS session) and `SAGE` malware family (`SAGEGIFT` persistence, `SAGELEAF` in-memory loader, `SAGEWAVE` C2).
  - **Extortion Wave:** Late Sept / Oct 2025 high-volume executive extortion emails dispatched via compromised third-party credentials harvested from infostealer logs. Mirrors Cl0p's historical MFT extortion playbook (Accellion, GoAnywhere, MOVEit, Cleo).

### 1.3 Hypervisor / Virtualization Attacks & VM Escape (`VMSA-2025-0004`)
Because VMware ESXi runs proprietary VMkernel lacking native EDR agents, hypervisors act as high-leverage blind spots where one script encrypts hundreds of VMs.

- **March 4, 2025 — VMware ESXi / Workstation / Fusion Escape Trio (`VMSA-2025-0004`, CISA KEV):**
  - **`CVE-2025-22224`** (CVSS 9.3, exploited 0-day): VMCI TOCTOU race condition → heap out-of-bounds write → arbitrary code execution inside host **VMX** process.
  - **`CVE-2025-22225`** (CVSS 8.2): Arbitrary kernel write from VMX context → full **sandbox escape** to host hypervisor.
  - **`CVE-2025-22226`** (CVSS 7.1): HGFS out-of-bounds read → leaks VMX memory (keys/credentials/layout) to stage escape.
  - **Chain:** `CVE-2025-22226` (info leak) → `CVE-2025-22224` (guest→VMX) → `CVE-2025-22225` (VMX→hypervisor kernel). Affected ESXi 7.0/8.0, Workstation 17.x, Fusion 13.x, VCF 4.x/5.x, Telco Cloud Platform; **no reliable workarounds existed**.
- **Native ESXi Ransomware Execution Sequence (Babuk-derived / Akira / Qilin / DragonForce):**
  1. `vim-cmd vmsvc/getallvms` → inventory all VMs.
  2. `vim-cmd vmsvc/power.off <vmid>` / `esxcli vm process list` + `esxcli vm process kill` → force-kill guest OSes to release `.vmdk` / `.vmx` file locks.
  3. Encrypt mounted VMFS datastores (`.vmdk`, `.vswp`, `.nvram`, `.vmx`) via Linux/ESXi ELF binaries.

### 1.4 Bring Your Own Vulnerable Driver (BYOVD) & Industrialized "EDR Killers"
Disabling EDR matured into a modular, commercialized ecosystem (**Terminator**, **EDRKillShifter**, **`AV-EDR-Killer`**) tracked by Sophos, Unit 42, SentinelLabs, ESET, and Broadcom/Symantec:
- **Multi-Driver "Buffet" Fallback:** Single packed loaders now embed **50–60 signed vulnerable drivers** and iterate automatically if WDAC/HVCI blocks an earlier driver.
- **High-Frequency Abused Drivers (2025–2026):**
  - **`Zam64.sys`** (Zemana AntiLogger/Anti-Malware, `CVE-2024-1853`) — core to *Terminator* variants and ported loaders.
  - **`BdApiUtil64.sys`** — deployed in multi-driver kits including **INC ransomware** campaigns.
  - **`wsftprm.sys`** (`CVE-2023-52271`) — integrated into `AV-EDR-Killer` frameworks.
  - **`ThrottleStop` / `rwdrv.sys`** — hardware voltage-tuning driver abused by **Qilin** for arbitrary kernel R/W.
- **Kernel Mechanics:** Drops signed `.sys` → `sc.exe create` / `NtCreateService` → raw `IOCTL` → `ZwTerminateProcess` / strip kernel callbacks / blind **ETW** → SOC perceives agent death as a routine crash or network drop.

### 1.5 RMM Abuse & "Daisy-Chaining"
- **Top Abused Legitimate Tools:** **AnyDesk**, **ScreenConnect**, **MeshCentral** (open-source), **SimpleHelp**, **Atera**, **Splashtop**.
- **Operational Pattern (Huntress / Rapid7 / The DFIR Report):** Digitally signed, outbound over vendor cloud TLS, frequently installed via scripts (e.g., `any.ps1`) as auto-start Windows services. **Daisy-chaining** installs 2–3 distinct RMM agents sequentially on the same host so remediating AnyDesk still leaves ScreenConnect or MeshCentral live.

---

## 2. Nation-State APTs, Telecom/Router Persistence, LOTL & Kernel/eBPF Rootkits

### 2.1 PRC-Nexus Edge, Telecom & Router Operations

#### Salt Typhoon (`RedMike` / `UNC5807` / `GhostEmperor`)
- **CISA Joint Advisory `AA25-239A` (August 2025, NSA/FBI/international) & Cisco Talos (early 2025):** Long-term espionage inside global telecom backbones, ISPs, and government lawful-intercept/wiretap infrastructure (e.g., US carrier compromises).
- **Primary Access:** Valid stolen credentials + LOTL + edge CVEs: **Cisco IOS XE** (`CVE-2023-20198`, `CVE-2023-20273`), **Ivanti Connect Secure/Policy Secure** (`CVE-2024-21887`), legacy Cisco Smart Install (`CVE-2018-0171`).
- **Router/Switch Tradecraft (EDR Blind Spot):**
  - Alters **ACLs, routing policies, local AAA accounts, TACACS+/RADIUS/SSH/SNMP** to pivot into management planes.
  - Configures unauthorized **GRE tunnels** (and IPsec tunnels) for covert persistent C2 and traffic redirection bypassing perimeter firewalls.
  - **`JumbledPath`** (Cisco Talos): Custom **Go-based ELF (x86-64)** remote packet-capture and proxy utility run from actor-controlled jump hosts. Captures network packets, compresses/encrypts exfil, and **clears/impairs system logs** along the connection path.

#### Volt Typhoon & Flax Typhoon (SOHO Router Covert Proxy Networks)
- **Volt Typhoon (KV-Botnet):** Pre-positions inside critical infrastructure (energy, water, comms, transport) using pure LOTL; masks C2 via **KV-botnet** hijacking EoL **Cisco & Netgear SOHO routers** (court-authorized DOJ/FBI deletion operation).
- **Flax Typhoon (`Raptor Train` Botnet):** Built a **>260,000-device** covert proxy botnet using a **Mirai** variant across SOHO routers, DVRs, and NAS appliances fronted by PRC shell contractors (FBI disruption late 2024; ongoing CISA/FBI *Secure by Design* pressure through 2025–2026).

### 2.2 Russian SVR — Midnight Blizzard / APT29 / Cozy Bear
- **OAuth 2.0 Device Code Phishing (Volexity / Microsoft TI):** Abuses legitimate `microsoft.com/devicelogin` flow (15-min code expiry) requesting high-privilege **first-party Client IDs** (e.g., Microsoft Office, Microsoft Graph PowerShell).
- **Multi-Channel Social Engineering:** Expanded beyond email and **Microsoft Teams** into encrypted/consumer messaging (**Signal**, **WhatsApp**) with real-time coaching so targets enter codes before expiry—completely bypassing passwords, traditional phishing filters, and standard MFA.
- **Post-Compromise Exfil:** Uses stolen access/refresh tokens via **Microsoft Graph API** for silent bulk mailbox enumeration and targeted thread exfiltration, evading `Mail Items Accessed` audit visibility.

### 2.3 DPRK Operations — Supply-Chain Crypto Heist & Remote IT Worker Extortion

#### Lazarus / `TraderTraitor` — Bybit $1.46B–$1.5B Heist (Feb 21, 2025; FBI PSA Feb 26, 2025)
- **Attack Chain:**
  1. **Developer Workstation Breach (early Feb 2025):** A **Safe{Wallet}** developer's macOS workstation ran a trojanized Docker project (disguised as a stock-trading coding test).
  2. **Cloud Credential Pivot:** Stolen **AWS session tokens** bypassed MFA into Safe's cloud hosting/CDN infrastructure.
  3. **UI Supply-Chain Injection (Blind-Signing):** Malicious JavaScript injected into `app.safe.global` altered transaction payloads strictly for Bybit's cold-to-warm wallet transfer on Feb 21, 2025. Executives visually approved a legitimate transfer UI while **blind-signing a malicious contract upgrade**, draining ~$1.46B–$1.5B in ETH/stETH/liquid-staking tokens.
  4. **Laundering:** Immediate fan-out swapping across thousands of blockchain addresses and cross-chain/DEX protocols.
- **Security Lesson:** Classic endpoint/host alerts at the *victim* (Bybit) saw **zero** compromise—the malicious boundary lay upstream in a third-party developer container → AWS token → frontend JS bundle.

#### DPRK Remote IT Workers (`FAMOUS CHOLLIMA` / `UNC5267`)
- **Scale & Dwell:** **122-day median dwell time** (M-Trends 2026). Uses stolen/fabricated US identities to pass HR screening and land remote engineering/IT roles.
- **Domestic "Laptop Farms":** US facilitators host dozens of corporate laptops wired to **KVM switches** and remote-access tools (disrupted by DOJ/FBI *Operation Lonestar Roundup* in Texas, Ohio, and multi-state sweeps with CrowdStrike).
- **2025–2026 Escalation:** Pivoted from salary siphoning to **source-code theft, privileged insider access, extortion, and intimidation** against employers discovering the scheme.

### 2.4 Linux / Cloud-Native Kernel & eBPF Rootkits (2025–2026)

| Family / Group | Architecture & Rootkit Mechanics | Key 2025–2026 Capabilities | Primary Researchers |
| :--- | :--- | :--- | :--- |
| **BPFDoor** | Passive cBPF/eBPF magic-packet backdoor | **>150 new samples** tracked; expanded eBPF filters for **IPv6, UDP, dynamic port-hopping** | Fortinet FortiGuard, Trend Micro, Broadcom |
| **Symbiote** | `LD_PRELOAD` + eBPF hooking | Cloaks processes, sockets, and packet captures from `ps`/`netstat`/user-space EDR | Broadcom/Symantec, Fortinet |
| **VoidLink** (late 2025–early 2026) | Modular **Zig** cloud-native framework; **AI-assisted** build; hybrid **LKM + eBPF + `LD_PRELOAD`** (`vl_stealth`) | **Server-side compilation (SRC)** builds custom kernel modules/eBPF bytecode per victim kernel; targets AWS/GCP/Azure/K8s/Docker; **portless ICMP tunneling** | Check Point, Elastic, Sysdig, Isovalent, Splunk |
| **PlushDaemon** (PRC APT) | Supply-chain trojanized installers (e.g., VPN clients) → `SlowStepper` backdoor | Network-device compromise & **AiTM positioning** for espionage | ESET |

**Why eBPF/LKM Breaks User-Space EDR:** Programs running inside kernel context with `CAP_BPF` / `CAP_SYS_ADMIN` drop packets, suppress syscall records, and unlink PIDs/sockets *before* user-space collectors observe them. Runtime defense requires load-time `bpf()` verification (e.g., Tetragon) and out-of-band integrity monitoring.

---

## 3. Infostealers, Browser Session/Cookie Hijack, ClickFix & OAuth Device-Code Phishing

### 3.1 ClickFix / FileFix / KongTuke (Human-as-Dropper)
- **Mechanism:** Compromised websites (often WordPress) display fake **Cloudflare Turnstile / reCAPTCHA**, broken document, or browser-update prompts. Clicking "verify" silently writes a whitespace-padded, obfuscated PowerShell/`mshta.exe` command to the OS **clipboard** and instructs the user to press `Win + R` → `Ctrl + V` → `Enter` (or paste into PowerShell/Terminal).
- **Why It Bypasses Email & Process-Tree Defenses:** No email attachment or Office macro executes. Crucially, the OS process tree shows **`explorer.exe` → `powershell.exe` / `mshta.exe` / `cmd.exe`** — severing the causal `SPAWN` link back to the browser process!
- **Documented Case (The DFIR Report, July 2025 — KongTuke FileFix / Interlock RAT):** Compromised WordPress → fake CAPTCHA clipboard paste → PowerShell stager → PHP/Node.js **Interlock RAT** → immediate automated recon (`systeminfo`, `tasklist`, `Get-Service`, ARP table).

### 3.2 Infostealers & The DPAPI vs. Chrome App-Bound Encryption Arms Race
- **Lumma Stealer (`Storm-2477`):** Dominant MaaS stealer heavily fed by ClickFix lures. **May 2025 takedown** by Microsoft DCU, DOJ, and Europol seized/disrupted **~2,300 domains** and C2 panels; operators quietly resurged later in 2025 shifting to stealthier staging (e.g., GitHub abuse).
- **Rhadamanthys:** Distributed via ClickFix/phishing; notably embeds encrypted payloads inside **steganographic PNG pixel data** reconstructed purely in memory to evade static scanning.
- **Vidar:** Major beneficiary of post-May 2025 Lumma displacement in underground markets.
- **Credential & Cookie Decryption Shift:**
  - *Legacy:* Chromium browsers encrypted cookies/passwords via user-scope Windows **DPAPI** — any user-level stealer decrypted master keys immediately.
  - *App-Bound Encryption (ABE):* Google Chrome bound cookie decryption to an elevated browser-verified system service, blocking naive user-level reads and forcing 2025–2026 stealers to evolve toward **process injection, privilege escalation, debugger/browser-spoofing, and live remote-debugging cookie extraction**.

### 3.3 Adversary-in-the-Middle (AiTM) PhaaS & Post-Takedown Pivot
- **Reverse-Proxy Mechanics (Evilginx, Tycoon 2FA, Mamba 2FA):** Transparent reverse proxy relays username, password, **and OTP/push MFA** in real time to Entra ID / Google Workspace, intercepting the issued **session cookie/token** directly.
- **Tycoon 2FA (`Storm-1747`):** Subscription PhaaS via Telegram using **Cloudflare Turnstile** anti-bot gates plus PDF/SVG/QR email lures. **March 2026 takedown** led by Microsoft, Europol, and Cloudflare (Cloudforce One) seized hundreds of domains and disrupted its Cloudflare Workers backend.
- **Immediate Pivot (Okta / eSentire):** Post-disruption, operators shifted heavily toward **OAuth Device Code Phishing** (`microsoft.com/devicelogin`) and browser-in-the-browser flows—making **FIDO2/WebAuthn** (origin-bound), **device compliance**, and **Continuous Access Evaluation (CAE)** essential.

---

## 4. The DFIR Report: Exact Intrusion Timelines (30 Seconds to Days)

Synthesizing published case studies from **The DFIR Report** (including *CrushFTP to INC Ransomware*, *Hide Your RDP: Password Spray Leads to RansomHub*, *KongTuke FileFix / Interlock RAT*, *BlueSky*, *LockBit Confluence*, *BlackSuit*, *Dagon Locker*, and *OneNote-to-RansomNote*):

### 4.1 Typical Sub-Minute → 2-Hour Execution Cadence

| Window Post-Foothold | Dominant Adversary Actions & Observed Tooling | Telemetry / Boundary Signature |
| :--- | :--- | :--- |
| **0–30 sec** | Automated IAB handoff (**22s median**, M-Trends 2026); fastest breakout (**27s**, CrowdStrike 2026); initial shell/stager callback; ClickFix `explorer.exe` → `powershell.exe -w hidden` / `mshta.exe` | Cross-boundary `EXT_NET`/clipboard → shell spawn; encoded/base64 payload shape |
| **1–10 min** | Automated host triage (`systeminfo`, `tasklist`, `Get-Service`, `arp -a`, `whoami`, `nltest`); AV/EDR recon; staged drop of **RMM** (`AnyDesk`, `ScreenConnect`, `SimpleHelp`, `MeshCentral`) or `any.ps1` auto-start service | Burst `EXEC` cadence; signed binary creating persistent service + outbound vendor-cloud TLS |
| **10–45 min** | Network & AD discovery (`AdFind`, `SoftPerfect`, `Advanced IP Scanner`, PowerView); **LSASS dumping** (injection into `dllhost.exe` / `WUAUCLT.exe`, `comsvcs.dll`, Mimikatz); browser DPAPI/cookie harvesting | `INJECT` + `MEM_OR_LSASS` read; high-fan-out internal `CONNECT` scan |
| **30–120 min** | **Kerberoasting** (`Invoke-Kerberoast`), **NTDS.dit** extraction (`wbadmin`, `vssadmin`, VSS, `ntdsutil`, Impacket); **72-min fastest-quartile exfil** (Unit 42 2026); credential stuffing / RDP/SMB/WinRM lateral movement; *hyper-fast ransomware* (e.g., **BlueSky SQL brute-force: 32 min TTR**; **LockBit Confluence: ~2 hr TTR**) | `ACCESS_CRED` on DC/KRBTGT; `STAGING_ARCHIVE` + `EXFIL` spike; `DELETE`/shadow-copy wipe |
| **2–178 hr** | Multi-host staging, secondary RMM daisy-chaining, **backup/Veeam destruction**, **BYOVD EDR killer** drop (`Zam64.sys`/`BdApiUtil64.sys`/`rwdrv.sys`), **Rclone** / renamed **Restic** (`winupdate.exe`) exfil to **Mega / Wasabi / S3 / FTP** → ransomware deploy (**60–94–178 hr** typical in INC / RansomHub / LockBit cases) | `KERNEL_MEM` driver load → sensor `HEARTBEAT_LOSS`; high-volume egress to new cloud-storage ASN; mass hypervisor `vim-cmd`/`esxcli` kill + VMFS write burst |
| **15–122+ days** | Long-dwell espionage / pre-staging / ransomware prior-compromise (**BlackSuit ~15d**, **Dagon Locker 29d**, **OneNote-to-RansomNote 34d**, **DPRK IT workers 122d median**, Salt Typhoon multi-year router persistence) | Low-energy recurring remote-access/KVM/API patterns surviving short rolling windows |

---

## 5. Concrete Gap Analysis vs. Current Aegis-CTM Implementation

Auditing [aegis_ctm/schema.py](../aegis_ctm/schema.py) and [aegis_ctm/invariants.py](../aegis_ctm/invariants.py) against the 2025–2026 evidence above surfaces **8 high-leverage architectural & invariant gaps**:

1. **Missing Recovery-Denial, Hypervisor & Backup Invariants (`INV-007`):** Current `INV-001`–`INV-006` have no deterministic rule covering Veeam/backup-repo tampering, VSS/shadow-copy deletion (`vssadmin`/`wbadmin`), or ESXi/Nutanix AHV control-plane kill sequences (`vim-cmd`/`esxcli vm process kill` + datastore writes).
2. **Missing BYOVD Kernel Load + Telemetry Dropout Watchdog (`INV-008`):** `INV-001` catches *explicit* `AUDIT_TAMPER` events, but BYOVD EDR killers (`Zam64.sys`, `BdApiUtil64.sys`, `wsftprm.sys`, `rwdrv.sys`) kill the sensor silently. Need a synthetic out-of-band `HEARTBEAT_LOSS` event correlated within $\Delta\tau$ of a `touches_kernel_or_mem` driver/service creation.
3. **Broken Process-Tree Causality in ClickFix & Helpdesk Vishing:** Current taint flows strictly along explicit `(u → v)` edges. ClickFix breaks the edge across the **human clipboard** (`browser` → `user` → `explorer.exe` → `powershell.exe`), and Scattered Spider breaks it across a **phone call** (`helpdesk` → `MFA reset` → `new IdP session`). Need a bounded temporal-session taint bridge (60–180s window via `USER` entity) + `MFA_RESET`/`POLICY_MODIFIED` birth taint on target identities.
4. **Pure-Extortion & OAuth Device-Code Blind Spot (`INV-009`):** `INV-004` requires `CRED_STORE`, `MEM_OR_LSASS`, or `STAGING_ARCHIVE` taint before egress. OAuth Connected App / Device Code / Salesloft Drift → Salesforce / Graph API exfil performs **zero disk staging and zero LSASS dump**. Add `BULK_API_READ` / `NEW_OAUTH_APP` taint birth rules and Device-Code-to-API-egress invariants.
5. **Signed RMM Abuse & Daisy-Chaining (`INV-010`):** Legitimate signed RMM agents (`AnyDesk`, `ScreenConnect`, `MeshCentral`, `SimpleHelp`, `Atera`, `Splashtop`) evade payload-shape heuristics. Track authorized RMM role allowlists per host and flag `≥2` distinct RMM agents appearing on one host within a sliding host window, or unauthorized RMM service creation + external TLS egress.
6. **Router/Switch, eBPF & LKM Control-Plane Visibility (`INV-011`):** Extend entity roles / capability coordinates (or add `NET_APPLIANCE`, `HYPERVISOR`, `BACKUP_REPO`, `OAUTH_APP` subtypes) for Salt Typhoon-style GRE/IPsec tunnel creation, ACL/AAA modifications, `JumbledPath`-style remote packet capture, and `VoidLink`/`BPFDoor` `CAP_BPF`/`init_module`/ICMP-listener transitions.
7. **Bimodal Memory & Taint Half-Life Calibration:** Current slow-taint half-life target (7–30 days) in [03_architecture_spec.md](03_architecture_spec.md) washes out **122-day DPRK IT worker dwell** and **multi-year Salt Typhoon** persistence. Tune slow CfC decay bias and monotonic taint retention to **90–180 days** (with fast CfC preserving **sub-second to 2-minute** granularity for 22s handoffs and 27s breakouts).
8. **Adaptation Firewall Hardening Against Slow Pre-Staged Poisoning:** Because **30% of ransomware begins with prior compromise** (M-Trends 2026), low-energy steady-state actions from a newly onboarded remote worker, KVM laptop farm, or pre-staged RMM/OAuth app can sneak below `guard_threshold` in `blocks_baseline_update()`. Enforce a **new-identity/new-RMM/new-OAuth quarantine window** and prevent single-host drift from mutating hierarchical role priors (`M_prior`).

---

## 6. Primary References & Advisories

- **Mandiant (Google Cloud):** *M-Trends 2025* (11d dwell, 33% exploits, 5d/10d/26d breakdown); *M-Trends 2026* (14d dwell, 122d DPRK/espionage, 22s handoff, 30% ransomware prior compromise, recovery denial).
- **CrowdStrike:** *Global Threat Report 2025* (48 min avg / 51s fastest breakout, +442% vishing, 79% malware-free, CHATTY SPIDER); *Global Threat Report 2026* (29 min avg / 27s fastest breakout, 82% malware-free); *FAMOUS CHOLLIMA* / laptop farm disruptions.
- **Palo Alto Networks Unit 42:** *Global Incident Response Report 2026* (72 min fastest-quartile exfil vs 285 min, 22% <1h, ~90% identity weakness, 99% excessive cloud perms).
- **Sophos:** *State of Ransomware 2025* (29% exploits, 21% phishing, 21% creds, 49%–54% backup restore, 38% paid more due to failed backups, $1.20M median demand, $1.53M mean recovery).
- **CISA / FBI / NSA / International Joint Advisories:**
  - `AA25-239A` (Aug 2025) — Salt Typhoon / PRC-nexus network infrastructure TTPs (`CVE-2023-20198`, `CVE-2023-20273`, `CVE-2024-21887`, `CVE-2018-0171`).
  - `AA24-109A` (updated Nov 13, 2025) — Akira Ransomware (>$244M, ESXi + Nutanix AHV, SonicWall `CVE-2024-40766`, Veeam `CVE-2023-27532`/`CVE-2024-40711`).
  - Scattered Spider Advisory (updated July 29, 2025) — helpdesk vishing, Okta, DragonForce.
  - FBI PSA (Feb 26, 2025) — DPRK `TraderTraitor` / Bybit $1.46B–$1.5B Safe{Wallet} heist; FBI Flash Alert on `UNC6040`/`UNC6395` Salesforce & Salesloft Drift; DOJ/FBI KV-botnet, Raptor Train, and *Operation Lonestar Roundup*.
- **Broadcom / VMware Security:** `VMSA-2025-0004` (March 4, 2025) — `CVE-2025-22224`, `CVE-2025-22225`, `CVE-2025-22226` ESXi VM escape chain.
- **Oracle / Google GTIG / Mandiant:** Oracle EBS `CVE-2025-61882` & `CVE-2025-61884` (Cl0p, `GOLDVEIN.JAVA`, `SAGEGIFT`/`SAGELEAF`/`SAGEWAVE`).
- **The DFIR Report:** *KongTuke FileFix / Interlock RAT* (July 2025), *CrushFTP to INC*, *Hide Your RDP: RansomHub*, *BlueSky* (32m), *LockBit Confluence* (~2h), *BlackSuit* (~15d), *Dagon Locker* (29d), *OneNote-to-RansomNote* (34d).
- **Vendor Deep-Dive Research:** Cisco Talos (`JumbledPath` / Salt Typhoon); Check Point, Elastic, Sysdig, Isovalent, Splunk (*VoidLink*); Fortinet / Trend Micro / Broadcom (*BPFDoor*, *Symbiote*, BYOVD *Terminator* / `Zam64.sys`); ESET (*PlushDaemon* / *SlowStepper*); SentinelLabs / Sophos / Unit 42 (`BdApiUtil64.sys`, `wsftprm.sys`, `ThrottleStop`/`rwdrv.sys`); Huntress & Rapid7 (RMM +277% YoY, daisy-chaining); Volexity & Microsoft TI (APT29 OAuth device code, Lumma May 2025 takedown, Tycoon 2FA March 2026 takedown w/ Europol & Cloudflare); Sekoia (*Mamba 2FA*, *Tycoon 2FA*).
