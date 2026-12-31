"""Regression tests for v0.4 Indian BFSI attacks, DPDP keyed-hash & RBI/CERT-In bundles."""

from __future__ import annotations

from aegis_ctm.compliance import (
    autonomy_mode_for_tier,
    build_compliance_bundle,
    classify_ntp_status,
    keyed_hash256,
)
from aegis_ctm.converters import (
    convert_android_apk_event,
    convert_payment_webhook,
    convert_upi_imps_txn,
)
from aegis_ctm.engine import AegisEngine
from aegis_ctm.schema import AutonomyMode, SeverityTier


def test_india_bfsi_invariants_end_to_end() -> None:
    eng = AegisEngine()

    # INV-013: Android sideload RTO/KYC APK -> Accessibility grant (CyberDakait / Party MaaS)
    apk = convert_android_apk_event({"device_id": "d1", "package_name": "rto_echallan.apk", "sideloaded": True, "requests_accessibility": True, "timestamp": 100.0})
    b13 = eng.process_event(apk.event)
    assert any(h.rule_id == "INV-013" for h in b13.hits)
    assert b13.policy.tier == SeverityTier.S4_CRITICAL

    # INV-014: Dormant account reactivated + sub-threshold UPI mule split (MuleHunter / I4C)
    mule = convert_upi_imps_txn({"src_account": "m1", "dst_account": "m2", "amount_inr": 49000, "rail": "UPI", "dormant_90d": True, "subthreshold_split": True, "timestamp": 110.0})
    b14 = eng.process_event(mule.event)
    assert any(h.rule_id == "INV-014" for h in b14.hits)

    # INV-015: Maker-checker bypass (BoM MahaPay Dec 2026 pattern)
    maha = convert_upi_imps_txn({"src_account": "corp1", "dst_account": "ext1", "amount_inr": 850000, "rail": "IMPS", "maker_checker_approved": False, "timestamp": 120.0})
    b15 = eng.process_event(maha.event)
    assert any(h.rule_id == "INV-015" for h in b15.hits)

    # INV-016: Test-env / leaked-cert calling production payout API (Pay Fin / Razorpay test-env)
    payfin = convert_upi_imps_txn({"src_account": "stg1", "dst_account": "prod_switch", "amount_inr": 350000, "rail": "IMPS", "from_test_env": True, "timestamp": 130.0})
    b16 = eng.process_event(payfin.event)
    assert any(h.rule_id == "INV-016" for h in b16.hits)

    # INV-017: Unsigned payment webhook (CVE-2026-11575 PhonePe empty secret)
    wh = convert_payment_webhook({"source_ip": "1.2.3.4", "endpoint": "/wc/phonepe", "signature_verified": False, "timestamp": 140.0})
    b17 = eng.process_event(wh.event)
    assert any(h.rule_id == "INV-017" for h in b17.hits)

    # INV-018: TOCTOU duplicate order race
    dup = convert_upi_imps_txn({"src_account": "u1", "dst_account": "u2", "amount_inr": 10000, "rail": "UPI", "duplicate_order_id": True, "timestamp": 150.0})
    b18 = eng.process_event(dup.event)
    assert any(h.rule_id == "INV-018" for h in b18.hits)

    # INV-019: IMPS / CBS reconciliation mismatch (UCO Bank IMPS / C-Edge pattern)
    uco = convert_upi_imps_txn({"src_account": "sw1", "dst_account": "cbs1", "amount_inr": 5000000, "rail": "IMPS", "recon_mismatch": True, "timestamp": 160.0})
    b19 = eng.process_event(uco.event)
    assert any(h.rule_id == "INV-019" for h in b19.hits)

    # Verify dual-SLA signed compliance bundle (CERT-In 6h + RBI DAKSH + NCIIPC + DPDP 72h)
    cb = build_compliance_bundle(b19, uco.event, signing_key=b"test-hsm-key-32-bytes-0123456789", ntp_offset_ms=820.0, ntp_stratum=2)
    assert "CERT-In-6h" in cb.sla_channels
    assert "RBI-DAKSH" in cb.sla_channels
    assert "NCIIPC-SOC" in cb.sla_channels
    assert "DPDP-Rule7-72h" in cb.sla_channels
    assert cb.autonomy_mode == "HIC"
    assert cb.retention_days_india_worm == 730
    assert cb.ntp_status["ntp_drift_compliance_flag"] is True
    assert cb.ntp_status["clock_tamper_security_flag"] is False
    assert cb.reason_codes


def test_dpdp_keyed_hash_and_raai_autonomy() -> None:
    d1 = keyed_hash256("9876543210", b"pepper-A")
    d2 = keyed_hash256("9876543210", b"pepper-B")
    assert len(d1) == 64 and d1 != d2
    assert autonomy_mode_for_tier(SeverityTier.S0_AMBIENT) == AutonomyMode.HOTL
    assert autonomy_mode_for_tier(SeverityTier.S2_ELEVATED) == AutonomyMode.HITL
    assert autonomy_mode_for_tier(SeverityTier.S4_CRITICAL) == AutonomyMode.HIC
    ntp = classify_ntp_status(ntp_offset_ms=10.0, clock_skew_sec=900.0, ntp_stratum=2)
    assert ntp["ntp_drift_compliance_flag"] is False
    assert ntp["clock_tamper_security_flag"] is True
