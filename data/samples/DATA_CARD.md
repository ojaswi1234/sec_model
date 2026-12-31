# Aegis-CTM Sample Dataset Card (`data/samples/`)

Detailed, reproducible, strictly chronological OCSF-aligned datasets for local verification, Purple-team validation, and immediate Kaggle/Colab bootstrapping.

## Files

| File | Events | Purpose |
| :--- | :---: | :--- |
| `ocsf_train_benign.jsonl` | 3000 | Benign-only chronological pretraining stream |
| `ocsf_calib_benign.jsonl` | 1000 | Future held-out benign conformal calibration stream |
| `ocsf_test_mixed.jsonl` | 1824 | Future mixed test stream (11 multi-stage attack families across all 9 domains) |
| `ocsf_adversarial_stress.jsonl` | 1038 | Red-team stress suite (15× chaff, 45 s sleep, polymorphism, prompt injection, clock backdating) |
| `public_real/otrf_lsass_ocsf.jsonl` | real | Converted real Windows Sysmon + Security telemetry from OTRF Security-Datasets (MITRE T1003.001) |

## Test Set Attack Campaigns

| Campaign | Malicious Events |
| :--- | :---: |
| `agent_burst` | 18 |
| `ai_agent_hijack` | 18 |
| `apt_exfil` | 24 |
| `audit_tamper` | 6 |
| `cicd_supply_chain` | 3 |
| `honeytoken` | 6 |
| `insider_lotl_drip` | 2 |
| `multi_agent_collusion` | 3 |
| `ot_safety_drift` | 2 |
| `social_bec_api` | 2 |
| `swarm_probe` | 60 |

## Domain Coverage (Test Set)

| Domain | Events |
| :--- | :---: |
| `AI_AGENT_MCP` | 183 |
| `CLOUD_K8S_API` | 194 |
| `ENCRYPTED_NETWORK` | 234 |
| `IDENTITY_IAM` | 188 |
| `INSIDER_LOTL` | 2 |
| `OS_ENDPOINT` | 650 |
| `OT_ICS_IOT_MOBILE` | 171 |
| `SOCIAL_FINANCIAL` | 2 |
| `SUPPLY_CHAIN_CICD` | 200 |

## Split Discipline (Arp et al. / Bilot et al.)
- **No random shuffling:** `train` → +1 h gap → `calib` → +1 h gap → `test`.
- **No raw PII/strings:** entities use BLAKE2b 64-bit hashes; payloads use 16 bounded numeric shape features.
- **For full-scale training:** see `scripts/download_datasets.py --list` for Kaggle/academic BETH, NF-UNSW-NB15, LANL, and DARPA TC pipelines.
