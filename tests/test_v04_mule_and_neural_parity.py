"""Tests for multi-event live mule pass-through detection & v0.4 schema/tier parity."""

from __future__ import annotations

import json
from pathlib import Path

from aegis_ctm.memory import BoundedEntityMemory
from aegis_ctm.schema import (
    CanonicalEvent,
    CapabilityCoords,
    D_CAP,
    D_SHAPE,
    D_TAINT,
    Domain,
    EntityRef,
    EntityType,
    Verb,
)

ROOT = Path(__file__).resolve().parents[1]


def test_live_multi_event_mule_fan_in_out_score() -> None:
    mem = BoundedEntityMemory()
    mule = EntityRef(500, EntityType.BANK_ACCOUNT)
    victim = EntityRef(100, EntityType.BANK_ACCOUNT)
    mem.update(CanonicalEvent(victim, mule, Verb.FUNDS_TRANSFER, CapabilityCoords(), timestamp=100.0, domain=Domain.PAYMENT_RAIL_BFSI))
    for i in range(4):
        dst = EntityRef(600 + i, EntityType.BANK_ACCOUNT)
        mem.update(CanonicalEvent(mule, dst, Verb.FUNDS_TRANSFER, CapabilityCoords(), timestamp=105.0 + i, domain=Domain.PAYMENT_RAIL_BFSI))
    score = mem.mule_burst_score(500)
    assert score >= 0.75


def test_tier_config_matches_schema_constants() -> None:
    cfg = json.loads((ROOT / "configs" / "aegis_tiers.json").read_text())
    for name, t in cfg["tiers"].items():
        assert t["d_cap"] == D_CAP, f"{name} d_cap mismatch"
        assert t["d_shape"] == D_SHAPE, f"{name} d_shape mismatch"
        assert t["taint_bits"] == D_TAINT, f"{name} taint_bits mismatch"


def test_crafty_falcon_penny_probe_then_bulk_payout() -> None:
    """CIAD-2026-0058: ₹1 penny-test followed by large payout within 15m spikes surprise."""
    import math
    mem = BoundedEntityMemory()
    src = EntityRef(801, EntityType.OAUTH_APP)
    dst = EntityRef(802, EntityType.PAYMENT_RAIL)
    # ₹1 probe (shape[0] = log1p(1)/18 ~= 0.0385)
    mem.update(CanonicalEvent(src, dst, Verb.FUNDS_TRANSFER, CapabilityCoords(), shape=(math.log1p(1.0) / 18.0,), timestamp=100.0, domain=Domain.PAYMENT_RAIL_BFSI))
    # ₹500,000 burst 3 minutes later (shape[0] = log1p(500000)/18 ~= 0.729)
    _, _, surp_big, _, _ = mem.update(CanonicalEvent(src, dst, Verb.FUNDS_TRANSFER, CapabilityCoords(), shape=(math.log1p(500000.0) / 18.0,), timestamp=280.0, domain=Domain.PAYMENT_RAIL_BFSI))
    assert surp_big >= 2.5
