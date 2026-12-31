"""End-to-end pure-Python tests for Aegis-CTM memory, conformal, engine & Purple mode."""

from __future__ import annotations

from aegis_ctm.conformal import TrimmedConformalGate
from aegis_ctm.engine import AegisEngine
from aegis_ctm.memory import BoundedEntityMemory
from aegis_ctm.purple import audit_telemetry_coverage, evaluate_stream
from aegis_ctm.schema import (
    CanonicalEvent,
    CapabilityCoords,
    Decision,
    Domain,
    EntityRef,
    EntityType,
    SeverityTier,
    TaintBit,
    Verb,
)
from aegis_ctm.synthetic import generate_splits


def test_memory_pins_tainted_against_pid_spray() -> None:
    mem = BoundedEntityMemory(total_slots=64, risk_shard_ratio=0.25)
    ev_attack = CanonicalEvent(
        src=EntityRef(1, EntityType.SOCKET),
        dst=EntityRef(2, EntityType.PROCESS),
        verb=Verb.CONNECT,
        cap=CapabilityCoords(trust_src=0.0, trust_dst=0.9, is_ingress=1.0),
        timestamp=10.0,
    )
    mem.update(ev_attack)
    mem.pin(2)

    # Spray 500 ephemeral benign processes into general shard
    for p in range(100, 600):
        ev = CanonicalEvent(
            src=EntityRef(p, EntityType.PROCESS),
            dst=EntityRef(p + 1000, EntityType.FILE),
            verb=Verb.READ,
            cap=CapabilityCoords(trust_src=0.8, trust_dst=0.8),
            timestamp=11.0 + p * 0.001,
        )
        mem.update(ev)

    victim = mem.get(2)
    assert victim is not None and victim.pinned
    assert victim.taint[int(TaintBit.EXT_NET)] > 0.99
    assert mem.evictions_gen > 0
    assert mem.evictions_risk == 0


def test_conformal_gate_blocks_poison_and_defers() -> None:
    gate = TrimmedConformalGate(alpha_low=0.05, alpha_high=0.01, eps_contamination=0.05, min_warmup=100)
    for i in range(200):
        gate.add_benign_score(float(i % 10) * 0.1)
    assert not gate.add_benign_score(999.0, blocked_by_firewall=True)
    assert gate.rejected_updates == 1

    dec_crit, p_crit, _ = gate.decide(0.0, critical_invariant_hit=True)
    assert dec_crit == Decision.CONTAIN_RECOMMEND and p_crit == 0.0

    dec_quiet, _, _ = gate.decide(0.05)
    assert dec_quiet == Decision.AUTO_CLOSE


def test_full_engine_catches_campaigns_with_compact_qoa() -> None:
    splits = generate_splits(
        seed=123,
        n_train=0,
        n_calib=400,
        n_test_benign=400,
        n_attacks_per_kind=2,
        chaff_per_step=15,
        sleep_gap_sec=30.0,
        calib_poison_eps=0.02,
    )
    engine = AegisEngine()
    metrics, bundles = evaluate_stream(engine, splits["calib"], splits["test"])

    assert metrics.campaign_detection_rate >= 0.80
    assert metrics.mean_subgraph_nodes <= 25.0
    assert any(b.policy.tier >= SeverityTier.S3_HIGH for b in bundles)
    assert any(b.anticipated_next_steps for b in bundles)
    assert any(b.minimal_cut_entity is not None for b in bundles)

    cov = audit_telemetry_coverage(splits["test"])
    assert cov["coverage_ratio"] > 0.7
    assert "OS_ENDPOINT" in cov["covered_domains"]
    assert "AI_AGENT_MCP" in cov["covered_domains"]


def test_engine_handles_polymorphic_and_pid_spray() -> None:
    splits = generate_splits(
        seed=77,
        n_train=0,
        n_calib=300,
        n_test_benign=200,
        n_attacks_per_kind=2,
        polymorphic=True,
        pid_spray_count=200,
    )
    engine = AegisEngine(memory=BoundedEntityMemory(total_slots=128, risk_shard_ratio=0.25))
    metrics, _ = evaluate_stream(engine, splits["calib"], splits["test"])
    assert metrics.campaign_detection_rate >= 0.80
    assert metrics.mean_subgraph_nodes <= 25.0
