"""Regression tests for v0.3 P0 bug fixes & 2025-2026 threat-intel invariants."""

from __future__ import annotations

from aegis_ctm.converters import (
    convert_cloudtrail_record,
    convert_github_action_record,
    convert_mcp_event,
    convert_otrf_record,
    extract_shape_features,
)
from aegis_ctm.engine import AegisEngine
from aegis_ctm.schema import (
    CanonicalEvent,
    CapabilityCoords,
    D_SHAPE,
    Domain,
    EntityRef,
    EntityType,
    SeverityTier,
    Verb,
)
from aegis_ctm.severity import SeverityAdaptiveController
from aegis_ctm.synthetic import _benign_event
import random


def test_b5_acting_src_taint_triggers_inv004() -> None:
    """proc_A -> lsass followed by proc_A -> evil_ip MUST fire INV-004."""
    eng = AegisEngine()
    proc_a = EntityRef(111, EntityType.PROCESS, criticality=1.1)
    lsass = EntityRef(222, EntityType.CREDENTIAL, criticality=1.4)
    evil = EntityRef(333, EntityType.SOCKET, criticality=1.0)

    ev1 = CanonicalEvent(
        src=proc_a, dst=lsass, verb=Verb.ACCESS_CRED,
        cap=CapabilityCoords(priv_src=0.5, priv_dst=0.95, touches_cred=1.0, touches_kernel_or_mem=1.0),
        timestamp=10.0, event_id=1,
    )
    ev2 = CanonicalEvent(
        src=proc_a, dst=evil, verb=Verb.EXFIL,
        cap=CapabilityCoords(priv_src=0.5, trust_src=0.9, trust_dst=0.0, is_egress=1.0),
        timestamp=12.0, event_id=2,
    )
    eng.process_event(ev1)
    b2 = eng.process_event(ev2)
    assert any(h.rule_id == "INV-004" for h in b2.hits)
    assert b2.policy.tier == SeverityTier.S4_CRITICAL


def test_b6_benign_low_priv_not_pinned_or_frozen() -> None:
    """Ordinary low-priv benign stream must NOT pin 99% of entities or reject 99% calib."""
    eng = AegisEngine()
    accepted = 0
    for i in range(200):
        ev = CanonicalEvent(
            src=EntityRef(100 + (i % 10), EntityType.PROCESS),
            dst=EntityRef(200 + (i % 10), EntityType.FILE),
            verb=Verb.READ,
            cap=CapabilityCoords(priv_src=0.1, priv_dst=0.2, trust_src=0.8, trust_dst=0.8),
            shape=(0.2,) * D_SHAPE,
            timestamp=100.0 + i * 0.5,
            event_id=i,
        )
        b = eng.process_event(ev)
        if not b.firewall_blocked_update:
            accepted += 1
    risk_n, _ = eng.memory.active_counts
    assert risk_n == 0
    assert accepted >= 150


def test_b7_clock_rollback_cannot_wipe_severity() -> None:
    ctrl = SeverityAdaptiveController()
    p0, _ = ctrl.step(src_hash=1, dst_hash=2, timestamp=1_700_000_000.0, anomaly_norm=0.95, hits=[], crosses_trust_boundary=True, has_sensitive_taint=True)
    assert p0.tier >= SeverityTier.S2_ELEVATED
    # Attacker sends backdated timestamp=0.0
    p_back, skew = ctrl.step(src_hash=3, dst_hash=2, timestamp=0.0, anomaly_norm=0.0, hits=[])
    assert skew == 1.0
    assert p_back.tier >= p0.tier
    # Next normal event at real timestamp MUST NOT collapse to S0!
    p_next, _ = ctrl.step(src_hash=3, dst_hash=2, timestamp=1_700_000_005.0, anomaly_norm=0.0, hits=[])
    assert p_next.tier >= p0.tier


def test_b8_otrf_entity_lineage_connects() -> None:
    ev1 = convert_otrf_record(
        {"EventID": 1, "Hostname": "WK1", "ParentImage": "explorer.exe", "Image": "C:\\cmd.exe", "UtcTime": "2025-01-01T00:00:01Z"},
        event_id=1,
    )
    ev2 = convert_otrf_record(
        {"EventID": 10, "Hostname": "WK1", "SourceImage": "C:\\cmd.exe", "TargetImage": "C:\\lsass.exe", "GrantedAccess": "0x1010", "UtcTime": "2025-01-01T00:00:02Z"},
        event_id=2,
    )
    assert ev1 is not None and ev2 is not None
    assert ev1.event.dst.key_hash == ev2.event.src.key_hash


def test_v03_owasp_supply_chain_oauth_byovd_edge_invariants() -> None:
    eng = AegisEngine()
    # INV-007: AI agent tampers with RULES_CONFIG (.cursorrules / .mcp.json)
    b7 = eng.process_event(CanonicalEvent(
        src=EntityRef(1, EntityType.AI_AGENT),
        dst=EntityRef(2, EntityType.RULES_CONFIG),
        verb=Verb.WRITE,
        cap=CapabilityCoords(is_config_or_rules_surface=1.0, is_ai_tool_boundary=1.0),
        timestamp=10.0, domain=Domain.AI_AGENT_MCP,
    ))
    assert any(h.rule_id == "INV-007" for h in b7.hits)

    # INV-008: MCP TOFU schema_hash rug pull
    t_ok = CanonicalEvent(
        src=EntityRef(10, EntityType.AI_AGENT),
        dst=EntityRef(20, EntityType.TOOL_MCP, schema_hash=12345),
        verb=Verb.INVOKE_TOOL, cap=CapabilityCoords(is_ai_tool_boundary=1.0), timestamp=20.0, domain=Domain.AI_AGENT_MCP,
    )
    t_rug = CanonicalEvent(
        src=EntityRef(10, EntityType.AI_AGENT),
        dst=EntityRef(20, EntityType.TOOL_MCP, schema_hash=99999),
        verb=Verb.INVOKE_TOOL, cap=CapabilityCoords(is_ai_tool_boundary=1.0), timestamp=25.0, domain=Domain.AI_AGENT_MCP,
    )
    eng.process_event(t_ok)
    b8 = eng.process_event(t_rug)
    assert any(h.rule_id == "INV-008" for h in b8.hits)

    # INV-009: CI/CD mutable tag repoint
    b9 = eng.process_event(CanonicalEvent(
        src=EntityRef(30, EntityType.CI_WORKFLOW),
        dst=EntityRef(31, EntityType.CI_WORKFLOW),
        verb=Verb.TAG_REPOINT, cap=CapabilityCoords(), timestamp=30.0, domain=Domain.SUPPLY_CHAIN_CICD,
    ))
    assert any(h.rule_id == "INV-009" for h in b9.hits)

    # INV-010: OAuth app bulk query
    b10 = eng.process_event(CanonicalEvent(
        src=EntityRef(40, EntityType.OAUTH_APP),
        dst=EntityRef(41, EntityType.SERVICE),
        verb=Verb.BULK_QUERY, cap=CapabilityCoords(is_oauth_or_nhi_flow=1.0, is_bulk_fanout_or_sweep=1.0),
        timestamp=40.0, domain=Domain.IDENTITY_IAM,
    ))
    assert any(h.rule_id == "INV-010" for h in b10.hits)

    # INV-011: Kernel driver load followed by silent HEARTBEAT_LOSS (BYOVD)
    eng.process_event(CanonicalEvent(
        src=EntityRef(50, EntityType.PROCESS),
        dst=EntityRef(51, EntityType.SERVICE),
        verb=Verb.EXEC, cap=CapabilityCoords(touches_kernel_or_mem=1.0), timestamp=50.0,
    ))
    b11 = eng.process_event(CanonicalEvent(
        src=EntityRef(50, EntityType.PROCESS),
        dst=EntityRef(51, EntityType.SERVICE),
        verb=Verb.HEARTBEAT_LOSS, cap=CapabilityCoords(), timestamp=55.0,
    ))
    assert any(h.rule_id == "INV-011" for h in b11.hits)

    # INV-012: Edge appliance tunnel/config tamper
    b12 = eng.process_event(CanonicalEvent(
        src=EntityRef(60, EntityType.HOST),
        dst=EntityRef(61, EntityType.EDGE_APPLIANCE, criticality=1.45),
        verb=Verb.MODIFY_POLICY, cap=CapabilityCoords(touches_persistence=1.0),
        timestamp=60.0, domain=Domain.ENCRYPTED_NETWORK,
    ))
    assert any(h.rule_id == "INV-012" for h in b12.hits)


def test_shape_detects_ansi_and_invisible_unicode_and_new_converters() -> None:
    s = extract_shape_features("hello\x1b[31m\u200b\u200c{{inject}}" + "A" * 32)
    assert len(s) == D_SHAPE
    assert s[16] > 0.0  # ansi escape
    assert s[17] > 0.0  # invisible unicode
    assert s[18] > 0.0  # base64 run density
    assert s[19] > 0.0  # template delimiter depth

    ct = convert_cloudtrail_record({"eventName": "GetSecretValue", "eventSource": "secretsmanager.amazonaws.com", "userIdentity": {"arn": "arn:aws:iam::1:role/app"}, "eventTime": "2026-01-01T00:00:00Z"})
    gh = convert_github_action_record({"action": "git.tag.update", "actor": "bot", "repo": "org/action", "created_at": "2026-01-01T00:00:00Z"})
    mc = convert_mcp_event({"agent_id": "a1", "tool_name": "rag_memory", "tool_schema": "v1", "arguments": "update .cursorrules", "timestamp": "2026-01-01T00:00:00Z"})
    assert ct.event.cap.touches_cred == 1.0
    assert gh.event.verb == Verb.TAG_REPOINT and gh.label == 1
    assert mc.event.dst.entity_type == EntityType.RULES_CONFIG


def test_severity_self_loop_preserves_s4() -> None:
    """Self-loop (src_hash == dst_hash, e.g. Security 1102 audit clear) must NOT wipe S4 to S0!"""
    eng = AegisEngine()
    same = EntityRef(77777, EntityType.PROCESS, criticality=1.4)
    ev = CanonicalEvent(
        src=same, dst=same, verb=Verb.AUDIT_TAMPER,
        cap=CapabilityCoords(touches_audit=1.0), timestamp=500.0,
    )
    b = eng.process_event(ev)
    assert any(h.rule_id == "INV-001" for h in b.hits)
    assert b.policy.tier == SeverityTier.S4_CRITICAL
    assert b.policy.sigma >= 0.99
