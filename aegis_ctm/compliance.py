"""RBI / CERT-In / NPCI / NCIIPC / DPDP compliance & governance helpers (v0.4).

Implements the concrete regulatory-engineering controls identified in
``docs/threat_intel/07_rbi_certin_npci_controls.md``:
  - Keyed BLAKE2b-256 pseudonymization (HSM-pepper ready) for low-entropy
    Indian mobile, PAN, Aadhaar-ref, and account identifiers (DPDP Act 2023).
  - RBI RAAI 2026 autonomy mapping (HOTL / HITL / HIC) + plain-language
    principal-factor reason codes (*Rajesh Agarwal* natural-justice due process).
  - CERT-In 6-hr Annexure-I / RBI DAKSH / DPDP Rule 7 (72-hr) dual-SLA
    structured evidence-bundle generator with 180d/365d/730d retention tiers.
  - NIC/NPL NTP compliance-drift vs. adversarial clock-tamper separation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Dict, List, Optional

from .engine import AlertBundle
from .schema import AutonomyMode, CanonicalEvent, SeverityTier


def keyed_hash256(value: str, pepper: bytes) -> str:
    """DPDP-aligned keyed BLAKE2b-256 digest (returns hex).

    Unlike unkeyed 8-byte hashes, a secret HSM/KMS pepper resists offline
    rainbow-table reversal of low-entropy Indian mobile/PAN/account numbers.
    """
    return hashlib.blake2b(value.encode("utf-8", errors="replace"), key=pepper[:64], digest_size=32).hexdigest()


def keyed_hash64(value: str, pepper: bytes) -> int:
    """Compact 64-bit keyed BLAKE2b integer key for bounded in-memory entity slots."""
    digest = hashlib.blake2b(value.encode("utf-8", errors="replace"), key=pepper[:64], digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=False)


def autonomy_mode_for_tier(tier: SeverityTier) -> AutonomyMode:
    """RBI RAAI 2026 tiered governance binding."""
    if tier in (SeverityTier.S0_AMBIENT, SeverityTier.S1_WATCH):
        return AutonomyMode.HOTL
    if tier in (SeverityTier.S2_ELEVATED, SeverityTier.S3_HIGH):
        return AutonomyMode.HITL  # Human review BEFORE account freeze/block
    return AutonomyMode.HIC  # Human-in-command kill-switch oversight


def classify_ntp_status(
    *,
    ntp_offset_ms: Optional[float],
    clock_skew_sec: float,
    ntp_stratum: Optional[int] = None,
) -> Dict[str, object]:
    """Separate CERT-In NTP compliance drift from adversarial clock tampering."""
    drift_flag = ntp_offset_ms is not None and abs(ntp_offset_ms) > 500.0
    bad_stratum = ntp_stratum is not None and (ntp_stratum <= 0 or ntp_stratum > 4)
    tamper_flag = abs(clock_skew_sec) > 300.0
    return {
        "ntp_drift_compliance_flag": bool(drift_flag or bad_stratum),
        "clock_tamper_security_flag": bool(tamper_flag),
        "ntp_offset_ms": ntp_offset_ms,
        "ntp_stratum": ntp_stratum,
    }


def reason_codes_for_alert(bundle: AlertBundle) -> List[str]:
    """Plain-language principal-factor explanation codes (supports due process)."""
    codes: List[str] = []
    for h in bundle.hits:
        codes.append(f"{h.rule_id}: {h.rationale}")
    if bundle.clock_skew_flag >= 1.0:
        codes.append("CLK-TAMPER: Event timestamp diverged sharply from monotonic receiver clock.")
    if bundle.observability_confidence < 0.8:
        codes.append("OBS-GAP: Telemetry completeness below 80%; silence is not treated as safe.")
    if bundle.policy.budget_throttled:
        codes.append("DOS-CAP: Non-critical deep rollout throttled to protect critical assets.")
    if not codes and bundle.energy > 0.0:
        codes.append(f"ANOM-ENERGY: Elevated behavioral prediction surprise ({bundle.energy:.3f}).")
    return codes


def retention_tier_days(tier: SeverityTier) -> int:
    """India-resident WORM retention policy mapping (CERT-In 180d / DPDP 365d / IT Act 730d)."""
    if tier >= SeverityTier.S3_HIGH:
        return 730
    if tier >= SeverityTier.S1_WATCH:
        return 365
    return 180


@dataclass(frozen=True)
class ComplianceEvidenceBundle:
    sla_channels: List[str]
    autonomy_mode: str
    retention_days_india_worm: int
    certin_report_within_hours: int
    dpdp_rule7_within_hours: Optional[int]
    ntp_status: Dict[str, object]
    reason_codes: List[str]
    payload_sha256: str
    hmac_signature: str
    body: Dict[str, object]


def build_compliance_bundle(
    bundle: AlertBundle,
    event: CanonicalEvent,
    *,
    signing_key: bytes,
    entity_org_id: str = "IN-BFSI-NODE",
    ntp_offset_ms: Optional[float] = None,
    ntp_stratum: Optional[int] = None,
) -> ComplianceEvidenceBundle:
    """Produce a signed dual-SLA incident package (6h CERT-In/RBI + 72h DPDP)."""
    tier = bundle.policy.tier
    sla: List[str] = []
    if tier >= SeverityTier.S2_ELEVATED or bundle.hits:
        sla.extend(["CERT-In-6h", "RBI-DAKSH"])
    if tier >= SeverityTier.S3_HIGH:
        sla.append("NCIIPC-SOC")
    dpdp_needed = any(h.rule_id in ("INV-003", "INV-004", "INV-010", "INV-019") for h in bundle.hits)
    if dpdp_needed:
        sla.append("DPDP-Rule7-72h")

    ntp_info = classify_ntp_status(
        ntp_offset_ms=ntp_offset_ms,
        clock_skew_sec=event.clock_skew_sec,
        ntp_stratum=ntp_stratum,
    )
    autonomy = autonomy_mode_for_tier(tier)
    reasons = reason_codes_for_alert(bundle)
    ret_days = retention_tier_days(tier)

    body: Dict[str, object] = {
        "org_id": entity_org_id,
        "event_id": event.event_id,
        "timestamp_utc": event.timestamp,
        "ingest_monotonic": event.ingest_time,
        "domain": event.domain.name,
        "severity_tier": tier.name,
        "sigma": round(bundle.policy.sigma, 4),
        "decision": bundle.decision.name,
        "autonomy_mode": autonomy.name,
        "invariants": [h.rule_id for h in bundle.hits],
        "attack_refs": [h.attack_ref for h in bundle.hits],
        "d3fend_refs": [h.d3fend_ref for h in bundle.hits],
        "reason_codes": reasons,
        "anticipated_next_steps": bundle.anticipated_next_steps,
        "minimal_cut_entity_hash": bundle.minimal_cut_entity,
        "subgraph_node_count": len(bundle.subgraph_nodes),
        "observability_confidence": bundle.observability_confidence,
        "ntp_status": ntp_info,
        "retention_days_india_worm": ret_days,
        "pii_present": False,  # Entity keys are keyed hashes; payloads are bounded numeric shapes
    }
    canonical_json = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical_json).hexdigest()
    sig = hmac.new(signing_key, canonical_json, hashlib.sha256).hexdigest()

    return ComplianceEvidenceBundle(
        sla_channels=sla,
        autonomy_mode=autonomy.name,
        retention_days_india_worm=ret_days,
        certin_report_within_hours=6 if "CERT-In-6h" in sla else 0,
        dpdp_rule7_within_hours=72 if dpdp_needed else None,
        ntp_status=ntp_info,
        reason_codes=reasons,
        payload_sha256=digest,
        hmac_signature=sig,
        body=body,
    )
