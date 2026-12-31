"""Severity-Adaptive Elastic Defense Controller for Aegis-CTM (v0.3).

Fixes all P0/P1 audit issues:
  - Monotonic ``last_time = max(last_time, timestamp)`` (defeats clock-rollback
    hysteresis wipeout S3 -> S0!).
  - Bounded LRU ``_states`` table & capped ``recent_sources`` (defeats OOM DoS).
  - Safer ``conformal_alpha_mult`` scaling (1, 1.5, 3, 6, 10) preventing 48% benign
    alert floods at S4 while still boosting local recall.
  - Explicit backward-clock skew tamper flagging.
"""

from __future__ import annotations

import math
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from .invariants import InvariantHit
from .schema import ComputeDepth, SensingDemand, SeverityTier


def tier_from_score(sigma: float) -> SeverityTier:
    if sigma < 0.20:
        return SeverityTier.S0_AMBIENT
    if sigma < 0.40:
        return SeverityTier.S1_WATCH
    if sigma < 0.65:
        return SeverityTier.S2_ELEVATED
    if sigma < 0.85:
        return SeverityTier.S3_HIGH
    return SeverityTier.S4_CRITICAL


def _invariant_floor(hits: List[InvariantHit]) -> float:
    if not hits:
        return 0.0
    max_sev = max(h.severity for h in hits)
    return {1: 0.35, 2: 0.55, 3: 0.80, 4: 1.00}.get(max_sev, 0.0)


@dataclass(frozen=True)
class ElasticPolicy:
    tier: SeverityTier
    sigma: float
    compute_depth: ComputeDepth
    a_max_decay: float
    attr_ring_k: int
    sensing_demand: SensingDemand
    conformal_alpha_mult: float
    freeze_baseline_update: bool
    pin_entity_memory: bool
    recommend_deception: bool
    rollout_horizon: int
    budget_throttled: bool = False


def policy_for_tier(
    tier: SeverityTier,
    sigma: float,
    *,
    budget_throttled: bool = False,
) -> ElasticPolicy:
    if tier == SeverityTier.S0_AMBIENT:
        return ElasticPolicy(tier, sigma, ComputeDepth.FAST_PATH, 0.99, 4, SensingDemand.COARSE, 1.0, False, False, False, 0, budget_throttled)
    if tier == SeverityTier.S1_WATCH:
        return ElasticPolicy(tier, sigma, ComputeDepth.STANDARD, 0.995, 8, SensingDemand.STANDARD, 1.5, False, False, False, 1, budget_throttled)
    if tier == SeverityTier.S2_ELEVATED:
        return ElasticPolicy(tier, sigma, ComputeDepth.STANDARD_PLUS, 0.999, 16, SensingDemand.DETAILED, 3.0, True, True, True, 2, budget_throttled)
    if tier == SeverityTier.S3_HIGH:
        depth = ComputeDepth.STANDARD_PLUS if budget_throttled else ComputeDepth.DEEP
        return ElasticPolicy(tier, sigma, depth, 0.9999, 32, SensingDemand.FULL, 6.0, True, True, True, 1 if budget_throttled else 3, budget_throttled)
    depth = ComputeDepth.DEEP if budget_throttled else ComputeDepth.FORENSIC_MAX
    return ElasticPolicy(tier, sigma, depth, 0.99999, 128, SensingDemand.CAPTURE_ALL, 10.0, True, True, True, 2 if budget_throttled else 5, budget_throttled)


@dataclass
class _EntitySeverityState:
    sigma: float = 0.0
    last_time: float = 0.0
    peak_sigma: float = 0.0
    recent_sources: Set[int] = field(default_factory=set)
    fanin_window_start: float = 0.0


class SeverityAdaptiveController:
    """Bounded, monotonic-clock, hysteresis-damped, DoS-capped elastic controller."""

    _COOLDOWN_HALF_LIFE_SEC: Dict[SeverityTier, float] = {
        SeverityTier.S0_AMBIENT: 10.0,
        SeverityTier.S1_WATCH: 120.0,
        SeverityTier.S2_ELEVATED: 1800.0,
        SeverityTier.S3_HIGH: 14400.0,
        SeverityTier.S4_CRITICAL: 86400.0,
    }

    def __init__(
        self,
        *,
        alpha_up: float = 0.70,
        spread_kappa: float = 0.60,
        swarm_window_sec: float = 30.0,
        swarm_threshold: int = 8,
        deep_budget_per_sec: int = 50,
        max_states: int = 65536,
        max_recent_sources: int = 64,
    ) -> None:
        self.alpha_up = alpha_up
        self.spread_kappa = spread_kappa
        self.swarm_window_sec = swarm_window_sec
        self.swarm_threshold = swarm_threshold
        self.deep_budget_per_sec = deep_budget_per_sec
        self.max_states = max(64, max_states)
        self.max_recent_sources = max(8, max_recent_sources)
        self._states: OrderedDict[int, _EntitySeverityState] = OrderedDict()
        self._budget_bucket: int = -1
        self._deep_used_in_bucket: int = 0

    def _get_or_create(self, key: int, ts: float) -> _EntitySeverityState:
        st = self._states.get(key)
        if st is not None:
            self._states.move_to_end(key)
            return st
        if len(self._states) >= self.max_states:
            # Prefer evicting lowest-sigma oldest entry so active incidents persist
            victim = min(list(self._states.items())[:64], key=lambda kv: kv[1].sigma)[0]
            self._states.pop(victim, None)
        st = _EntitySeverityState(last_time=ts, fanin_window_start=ts)
        self._states[key] = st
        return st

    def _decay(self, state: _EntitySeverityState, now: float) -> float:
        dt = max(0.0, now - state.last_time)
        if dt == 0.0 or state.sigma <= 0.0:
            return state.sigma
        half_life = self._COOLDOWN_HALF_LIFE_SEC[tier_from_score(state.sigma)]
        lam = math.log(2.0) / half_life
        return state.sigma * math.exp(-lam * dt)

    def _update_fanin(self, state: _EntitySeverityState, src_hash: int, now: float) -> float:
        if now - state.fanin_window_start > self.swarm_window_sec:
            state.fanin_window_start = now
            state.recent_sources.clear()
        if len(state.recent_sources) < self.max_recent_sources:
            state.recent_sources.add(src_hash)
        count = len(state.recent_sources)
        if count <= 2:
            return 0.0
        return min(1.0, (count - 2) / max(1, self.swarm_threshold))

    def _check_deep_budget(self, now: float, asset_criticality: float, is_symbolic_critical: bool) -> bool:
        bucket = int(max(0.0, now))
        # Monotonic bucket guard prevents timestamp jitter from resetting the budget!
        if bucket > self._budget_bucket:
            self._budget_bucket = bucket
            self._deep_used_in_bucket = 0
        if is_symbolic_critical or asset_criticality >= 1.2:
            return False
        if self._deep_used_in_bucket >= self.deep_budget_per_sec:
            return True
        self._deep_used_in_bucket += 1
        return False

    def step(
        self,
        *,
        src_hash: int,
        dst_hash: int,
        timestamp: float,
        anomaly_norm: float,
        hits: List[InvariantHit],
        asset_criticality: float = 1.0,
        killchain_stage_bonus: float = 0.0,
        observability_confidence: float = 1.0,
        crosses_trust_boundary: bool = False,
        has_sensitive_taint: bool = False,
        event_time_skew_sec: float = 0.0,
    ) -> Tuple[ElasticPolicy, float]:
        src_state = self._get_or_create(src_hash, timestamp)
        dst_state = self._get_or_create(dst_hash, timestamp)

        # Detect backward clock rollback tamper attempt (never roll last_time back!)
        backward_rollback = timestamp < dst_state.last_time - 5.0
        eff_now = max(dst_state.last_time, timestamp)

        src_sigma = self._decay(src_state, max(src_state.last_time, timestamp))
        dst_sigma_prev = self._decay(dst_state, eff_now)

        swarm_signal = self._update_fanin(dst_state, src_hash, eff_now)
        blindspot_bonus = 0.25 * max(0.0, 1.0 - max(0.0, min(1.0, observability_confidence)))
        skew_flag = 1.0 if (abs(event_time_skew_sec) > 300.0 or backward_rollback) else 0.0

        inv_floor = _invariant_floor(hits)
        raw_evidence = max(
            0.0,
            min(
                1.0,
                max(anomaly_norm, 0.70 * swarm_signal)
                + killchain_stage_bonus
                + blindspot_bonus
                + 0.25 * skew_flag,
            ),
        )
        weighted = max(0.0, min(1.0, raw_evidence * max(0.25, min(1.5, asset_criticality))))

        if (
            not crosses_trust_boundary
            and not has_sensitive_taint
            and inv_floor < 0.80
            and asset_criticality < 1.1
        ):
            weighted = min(weighted, 0.55)

        coupled_from_src = self.spread_kappa * src_sigma if (crosses_trust_boundary or has_sensitive_taint) else 0.0
        candidate = max(weighted, inv_floor, coupled_from_src)

        if inv_floor >= 0.80:
            new_sigma = max(dst_sigma_prev, inv_floor)
        elif candidate >= dst_sigma_prev:
            new_sigma = self.alpha_up * candidate + (1.0 - self.alpha_up) * dst_sigma_prev
        else:
            new_sigma = dst_sigma_prev

        dst_state.sigma = max(0.0, min(1.0, new_sigma))
        dst_state.last_time = eff_now
        dst_state.peak_sigma = max(dst_state.peak_sigma, dst_state.sigma)
        if src_hash != dst_hash:
            src_state.sigma = src_sigma
            src_state.last_time = max(src_state.last_time, timestamp)

        tier = tier_from_score(dst_state.sigma)
        throttled = False
        if tier in (SeverityTier.S3_HIGH, SeverityTier.S4_CRITICAL):
            throttled = self._check_deep_budget(eff_now, asset_criticality, inv_floor >= 0.80)
        return policy_for_tier(tier, dst_state.sigma, budget_throttled=throttled), skew_flag

    def get_sigma(self, entity_hash: int, now: float) -> float:
        st = self._states.get(entity_hash)
        if st is None:
            return 0.0
        return self._decay(st, max(st.last_time, now))
