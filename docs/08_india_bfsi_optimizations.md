# 08 — Indian BFSI & Regulatory Optimizations (v0.3 → v0.4)

Synthesized from deep primary-source research on **Indian banking breaches, fintech/UPI/APK fraud, and RBI/CERT-In/NPCI/DPDP regulations**:
- [06_indian_bfsi_leaks_upi_apk_mules.md](threat_intel/06_indian_bfsi_leaks_upi_apk_mules.md) (**124 verified cited URLs**) — *Bank of Maharashtra MahaPay* (Dec 2026, ₹92.54 cr / 1,113 txns / 57 banks), *Bank of Baroda* (Jul 2026), *C-Edge Technologies* (`CVE-2024-23897` Jenkins via Brontoo / RansomEXX v2.0, ~300 RRBs/coop banks isolated by NPCI), *UCO Bank IMPS* (₹820 cr), *Pay Fin* (₹9.04 cr payout API), *Omniware* (₹4.35 cr), *Razorpay* (~₹77 cr test-env), *PhonePe WooCommerce* (`CVE-2026-11575` empty webhook secret), *Nupay S3* (273k+ NACH docs), *CloudSEK 6.2 TB Azure SAS* (Nov 2026), *30k+ public Postman workspaces*, *React2Keys* (`CVE-2025-55182`), *Star Health* (31M / 7.24 TB), *Angel One* (~7.9M), *Motilal Oswal* (LockBit), *Niva Bupa*, *WazirX* (~$230–235M), *CoinDCX* (~$44M), *CyberDakait* (17,960 devices, 7.6M SMS), *Party* MaaS + LSPosed UPI SIM-binding bypass, Seqrite 3-stage RTO/PM-Kisan APKs, *DroidLock*, and I4C's **36.13 lakh Layer-1 mule accounts** (₹22,495 cr lost in 2025).
- [07_rbi_certin_npci_controls.md](threat_intel/07_rbi_certin_npci_controls.md) — **RBI Cybersecurity, Technology: Risk, Resilience & Assurance Framework (Jul 31, 2026)**, **CERT-In `No. 20(3)/2022`** (6-hr reporting, 180-day India rolling logs, NIC/NPL NTP sync), **RBIH `MuleHunter.ai` & DPIP Smart Registry (IDPIC)**, **NPCI UPI Consolidated Circular (Sep 2026)**, **DPDP Act 2023 + DPDP Rules 2025** (Rule 6 1-yr log retention / ₹250 Cr cap, Rule 7 72-hr notice / ₹200 Cr cap), and **RBI RAAI 2026 (HOTL / HITL / HIC)**.
- [05_indian_banks_core_vendors.md](threat_intel/05_indian_banks_core_vendors.md) — **Rajya Sabha UQ 876 (Dec 29, 2026)** (`91 → 125 → 181 → 384` incidents, `₹419.23 Cr` in 2026 — 5.5× loss spike!), **CERT-In `CIAD-2026-0058` (`CRAFTY FALCON`, Nov 4, 2026)** using agentic frameworks (`ARTEX`, `PentAGI`, `Cairn`, `CyberStrikeAI`) firing **₹1 penny-tests → off-hours bulk payouts**, **Jio Payments Bank / `EpikInDiFi` (Dec 19, 2026, ₹3.63 Cr in 17 min)**, **BoM `MahaPay` (Dec 14–17, 2026)**, **Razorpay India (Nov 2026, ~₹26 Cr staging→prod)**, **C-Edge/Brontoo (`CVE-2024-23897`, RansomEXX v2.0, ~300 RRBs/coop banks)**, **UCO Bank IMPS (₹820 Cr)**, **Cosmos Bank**, and **SEBI's CDSL penalty (12-mo LockBit dwell via uninventoried ADFS)**.

---

## v0.4 Upgrades Shipped in Code

1. **Schema (`aegis_ctm/schema.py`):**
   - `Domain`: added **`PAYMENT_RAIL_BFSI = 9`** (now 10 domains).
   - `EntityType` (16 → 20): `PAYMENT_RAIL`, `BANK_ACCOUNT`, `WEBHOOK_ENDPOINT`, `MOBILE_DEVICE`.
   - `Verb` (22 → 28): `FUNDS_TRANSFER`, `WEBHOOK_CALLBACK`, `GRANT_ACCESSIBILITY`, `SIM_OR_BIOMETRIC_AUTH`, `RECON_MISMATCH`, `PAM_BREAKGLASS`.
   - `TaintBit` (24 → 32): context bits (`SIDELOADED_APK`, `DORMANCY_BROKEN`, `SUBTHRESHOLD_SPLIT`, `SIM_OR_BIOMETRIC_EVENT`) kept **out** of `HIGH_RISK_TAINT_BITS` so retail UPI traffic never floods `_risk_shard`; high-risk bits (`ANDROID_A11Y_HOOK`, `MAKER_CHECKER_MISSING`, `CERT_OR_TEST_ENV_LEAK`, `UNSIGNED_WEBHOOK`) pin & freeze.
   - `CapabilityCoords` (24 → 32): 8 BFSI/payment/mobile boundary flags + `AutonomyMode` (`HOTL`/`HITL`/`HIC`) + `ntp_offset_ms`.
2. **Symbolic Invariants (`aegis_ctm/invariants.py` — `INV-013..INV-020`):**
   - `INV-013`: Android sideload → accessibility / notif / LSPosed takeover
   - `INV-014`: Dormant-account reactivation + rapid sub-threshold mule split burst
   - `INV-015`: Maker-checker bypass (*MahaPay* pattern)
   - `INV-016`: Test-env / leaked-cert unauthorized payout API (*Pay Fin*, *Omniware*, *Razorpay*)
   - `INV-017`: Unsigned / invalid payment webhook (`CVE-2026-11575` *PhonePe*)
   - `INV-018`: TOCTOU duplicate-credit / missing idempotency race
   - `INV-019`: Switch/CBS reconciliation mismatch & third-party vendor isolation breach (*UCO IMPS*, *C-Edge*)
   - `INV-020`: Unapproved PAM break-glass & post-SIM-swap/AePS cash-out velocity
3. **Compliance & Governance (`aegis_ctm/compliance.py` — NEW):**
   - **`keyed_hash256()` / `keyed_hash64()`** — HSM-pepper **keyed BLAKE2b** (fixes DPDP flaw where unkeyed 8-byte hashes on Indian mobile/PAN/acct IDs remain reversible Personal Data!).
   - **`build_compliance_bundle()`** — HMAC-signed dual-SLA export (`CERT-In-6h`, `RBI-DAKSH`, `NCIIPC-SOC`, `DPDP-Rule7-72h`) with `180d / 365d / 730d` India-resident WORM retention tiers.
   - **`autonomy_mode_for_tier()`** — `HOTL` (`S0–S1`), `HITL` (`S2–S3`, before customer account freeze!), `HIC` (`S4` kill-switch).
   - **`reason_codes_for_alert()`** — plain-language principal-factor explanation codes (*Rajesh Agarwal* natural-justice due process!).
   - **`classify_ntp_status()`** — separates CERT-In NTP compliance drift from adversarial clock tampering.
4. **BFSI Converters (`aegis_ctm/converters.py`):**
   - `convert_upi_imps_txn()` (with optional HSM pepper), `convert_payment_webhook()`, and `convert_android_apk_event()`.
