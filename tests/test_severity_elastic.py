"""Tests for Aegis-CTM Severity-Adaptive Elastic Defense Controller."""

from __future__ import annotations

from aegis_ctm.invariants import evaluate_invariants
from aegis_ctm.schema import (
    CanonicalEvent,
    CapabilityCoords,
    ComputeDepth,
    Domain,
    EntityRef,
    EntityType,
    SensingDemand,
    SeverityTier,
    TaintBit,
    Verb,
)
from aegis_ctm.severity import SeverityAdaptiveController


def test_ambient_stays_fast_path() -> None:
    ctrl = SeverityAdaptiveController()
    pol, skew = ctrl.step(
        src_hash=1,
        dst_hash=2,
        timestamp=100.0,
        anomaly_norm=0.05,
        hits=[],
        asset_criticality=0.8,
    )
    assert pol.tier == SeverityTier.S0_AMBIENT
    assert pol.compute_depth == ComputeDepth.FAST_PATH
    assert pol.sensing_demand == SensingDemand.COARSE
    assert not pol.freeze_baseline_update
    assert pol.rollout_horizon == 0
    assert skew == 0.0


def test_symbolic_critical_escalates_and_freezes_baseline() -> None:
    ctrl = SeverityAdaptiveController()
    ev = CanonicalEvent(
        src=EntityRef(10, EntityType.PROCESS, criticality=0.35),  # Even low-value asset!
        dst=EntityRef(20, EntityType.FILE, criticality=0.35),
        verb=Verb.AUDIT_TAMPER,
        cap=CapabilityCoords(touches_audit=1.0),
        timestamp=100.0,
    )
    hits = evaluate_invariants(ev, (0.0,) * 16, (0.0,) * 16)
    pol, _ = ctrl.step(
        src_hash=10,
        dst_hash=20,
        timestamp=100.0,
        anomaly_norm=0.1,
        hits=hits,
        asset_criticality=0.35,
    )
    assert pol.tier == SeverityTier.S4_CRITICAL
    assert pol.freeze_baseline_update is True
    assert pol.pin_entity_memory is True
    assert pol.attr_ring_k == 128
    assert pol.sensing_demand == SensingDemand.CAPTURE_ALL
    assert pol.rollout_horizon == 5
    assert pol.recommend_deception is True
    assert not pol.budget_throttled  # Critical symbolic never starved!


def test_hysteresis_defeats_sleep_to_reset() -> None:
    ctrl = SeverityAdaptiveController()
    ev = CanonicalEvent(
        src=EntityRef(10, EntityType.PROCESS),
        dst=EntityRef(20, EntityType.SOCKET),
        verb=Verb.EXFIL,
        cap=CapabilityCoords(is_egress=1.0),
        timestamp=1000.0,
    )
    src_taint = tuple(1.0 if i == int(TaintBit.CRED_STORE) else 0.0 for i in range(16))
    hits = evaluate_invariants(ev, src_taint, (0.0,) * 16)
    pol0, _ = ctrl.step(
        src_hash=10,
        dst_hash=20,
        timestamp=1000.0,
        anomaly_norm=0.9,
        hits=hits,
        has_sensitive_taint=True,
    )
    assert pol0.tier == SeverityTier.S4_CRITICAL

    # Attacker sleeps 60 seconds and emits totally benign traffic
    pol1, _ = ctrl.step(
        src_hash=99,
        dst_hash=20,
        timestamp=1060.0,
        anomaly_norm=0.0,
        hits=[],
    )
    assert pol1.tier == SeverityTier.S4_CRITICAL
    assert pol1.freeze_baseline_update is True
    assert pol1.sigma > 0.99


def test_blast_radius_scoped_never_global_storm() -> None:
    ctrl = SeverityAdaptiveController()
    # Infect src=10 -> dst=20 crossing trust boundary
    ev = CanonicalEvent(
        src=EntityRef(10, EntityType.PROCESS),
        dst=EntityRef(20, EntityType.SOCKET),
        verb=Verb.AUDIT_TAMPER,
        cap=CapabilityCoords(touches_audit=1.0),
        timestamp=500.0,
    )
    hits = evaluate_invariants(ev, (0.0,) * 16, (0.0,) * 16)
    ctrl.step(src_hash=10, dst_hash=20, timestamp=500.0, anomaly_norm=0.9, hits=hits)

    # Tainted neighbor 30 linked to compromised 20 gets neighborhood escalation
    pol_neighbor, _ = ctrl.step(
        src_hash=20,
        dst_hash=30,
        timestamp=501.0,
        anomaly_norm=0.1,
        hits=[],
        crosses_trust_boundary=True,
        has_sensitive_taint=True,
    )
    assert pol_neighbor.tier >= SeverityTier.S2_ELEVATED
    assert pol_neighbor.conformal_alpha_mult >= 3.0

    # Completely unrelated clean host 999 -> 1000 stays quiet S0!
    pol_clean, _ = ctrl.step(
        src_hash=999,
        dst_hash=1000,
        timestamp=501.0,
        anomaly_norm=0.02,
        hits=[],
    )
    assert pol_clean.tier == SeverityTier.S0_AMBIENT
    assert pol_clean.conformal_alpha_mult == 1.0


def test_probe_noise_and_dos_budget_cap() -> None:
    ctrl = SeverityAdaptiveController(deep_budget_per_sec=2)
    # Noisy external probes on low-value host cannot reach S4 breach mode
    pol_probe, _ = ctrl.step(
        src_hash=50,
        dst_hash=60,
        timestamp=10.0,
        anomaly_norm=1.0,
        hits=[],
        asset_criticality=0.6,
        crosses_trust_boundary=False,
        has_sensitive_taint=False,
    )
    assert pol_probe.tier <= SeverityTier.S2_ELEVATED

    # Exhaust deep compute budget with non-critical high-severity events on normal hosts
    throttled_seen = False
    for i in range(5):
        pol, _ = ctrl.step(
            src_hash=100 + i,
            dst_hash=200 + i,
            timestamp=20.0,
            anomaly_norm=0.95,
            hits=[],
            asset_criticality=1.0,
            crosses_trust_boundary=True,
            has_sensitive_taint=True,
        )
        if pol.budget_throttled:
            throttled_seen = True
    assert throttled_seen

    # Critical asset (IdP / Prod DB) bypasses compute throttling!
    pol_vip, _ = ctrl.step(
        src_hash=300,
        dst_hash=400,
        timestamp=20.0,
        anomaly_norm=0.95,
        hits=[],
        asset_criticality=1.4,
        crosses_trust_boundary=True,
        has_sensitive_taint=True,
    )
    assert not pol_vip.budget_throttled
    assert pol_vip.compute_depth in (ComputeDepth.DEEP, ComputeDepth.FORENSIC_MAX)


def test_swarm_fanin_epistemic_and_dual_clock() -> None:
    ctrl = SeverityAdaptiveController(swarm_threshold=6)
    # 10 distinct sources each send a low-anomaly probe (0.10) to target 777
    pol = None
    for src_id in range(1, 11):
        pol, _ = ctrl.step(
            src_hash=src_id,
            dst_hash=777,
            timestamp=100.0 + src_id * 0.5,
            anomaly_norm=0.10,
            hits=[],
            crosses_trust_boundary=True,
        )
    assert pol is not None and pol.tier >= SeverityTier.S2_ELEVATED

    # Epistemic blind spot raises severity even when neural anomaly is 0
    pol_blind, _ = ctrl.step(
        src_hash=50,
        dst_hash=888,
        timestamp=200.0,
        anomaly_norm=0.0,
        hits=[],
        observability_confidence=0.0,
    )
    assert pol_blind.sigma >= 0.15

    # Dual-clock tamper detection flags backdated timestamps
    ev_skew = CanonicalEvent(
        src=EntityRef(1, EntityType.AI_AGENT),
        dst=EntityRef(2, EntityType.TOOL_MCP),
        verb=Verb.INVOKE_TOOL,
        cap=CapabilityCoords(is_ai_tool_boundary=1.0),
        timestamp=1000.0,
        ingest_time=2500.0,
        domain=Domain.AI_AGENT_MCP,
    )
    _, skew_flag = ctrl.step(
        src_hash=1,
        dst_hash=2,
        timestamp=ev_skew.timestamp,
        anomaly_norm=0.1,
        hits=[],
        event_time_skew_sec=ev_skew.clock_skew_sec,
    )
    assert skew_flag == 1.0
