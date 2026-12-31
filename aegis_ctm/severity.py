"""Severity-Adaptive Elastic Defense Controller for Aegis-CTM.

Computes an entity- and neighborhood-scoped severity field Sigma(v, t) in [0, 1]
with:
  - Asset-criticality weighting + hard symbolic override
  - Asymmetric continuous-time hysteresis (defeats sleep-to-reset attacks)
  - Causal blast-radius coupling (local -> tainted neighbors, never global storm)
  - Six elastic control axes: compute depth, memory retention, attribution K,
    active sensing demand, scoped conformal FPR multiplier, adaptation freeze
  - Per-window compute-budget cap prioritizing high-value assets (defeats
    severity-fatigue / alert-storm DoS)
  - Swarm fan-in & epistemic blind-spot signals
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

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
    """Dynamic compute, memory, sensing, calibration, and safety knobs for one event."""

    tier: SeverityTier
    sigma: float
    compute_depth: ComputeDepth
    a_max_decay: float  # Stretches retention horizon during incidents
    attr_ring_k: int  # Expands causal attribution buffer during incidents
    sensing_demand: SensingDemand  # Feedback signal to OS/eBPF/net/AI sensor
    conformal_alpha_mult: float  # Scoped strictly to tainted neighborhood
    freeze_baseline_update: bool  # Self-preservation against mid-breach poisoning
    pin_entity_memory: bool  # Prevents eviction under PID-spray DoS
    recommend_deception: bool  # Suggests low-risk honeytoken/trap deployment
    rollout_horizon: int  # 0 at S0, up to 5 anticipatory steps at S4
    budget_throttled: bool = False  # True if capped by alert-storm DoS budget


def policy_for_tier(
    tier: SeverityTier,
    sigma: float,
    *,
    budget_throttled: bool = False,
) -> ElasticPolicy:
    """Map severity tier to concrete elastic control parameters."""
    if tier == SeverityTier.S0_AMBIENT:
        return ElasticPolicy(
            tier=tier,
            sigma=sigma,
            compute_depth=ComputeDepth.FAST_PATH,
            a_max_decay=0.99,
            attr_ring_k=4,
            sensing_demand=SensingDemand.COARSE,
            conformal_alpha_mult=1.0,
            freeze_baseline_update=False,
            pin_entity_memory=False,
            recommend_deception=False,
            rollout_horizon=0,
            budget_throttled=budget_throttled,
        )
    if tier == SeverityTier.S1_WATCH:
        return ElasticPolicy(
            tier=tier,
            sigma=sigma,
            compute_depth=ComputeDepth.STANDARD,
            a_max_decay=0.995,
            attr_ring_k=8,
            sensing_demand=SensingDemand.STANDARD,
            conformal_alpha_mult=2.0,
            freeze_baseline_update=False,
            pin_entity_memory=False,
            recommend_deception=False,
            rollout_horizon=1,
            budget_throttled=budget_throttled,
        )
    if tier == SeverityTier.S2_ELEVATED:
        return ElasticPolicy(
            tier=tier,
            sigma=sigma,
            compute_depth=ComputeDepth.STANDARD_PLUS,
            a_max_decay=0.999,
            attr_ring_k=16,
            sensing_demand=SensingDemand.DETAILED,
            conformal_alpha_mult=5.0,
            freeze_baseline_update=True,
            pin_entity_memory=True,
            recommend_deception=True,
            rollout_horizon=2,
            budget_throttled=budget_throttled,
        )
    if tier == SeverityTier.S3_HIGH:
        depth = ComputeDepth.STANDARD_PLUS if budget_throttled else ComputeDepth.DEEP
        return ElasticPolicy(
            tier=tier,
            sigma=sigma,
            compute_depth=depth,
            a_max_decay=0.9999,
            attr_ring_k=32,
            sensing_demand=SensingDemand.FULL,
            conformal_alpha_mult=15.0,
            freeze_baseline_update=True,
            pin_entity_memory=True,
            recommend_deception=True,
            rollout_horizon=1 if budget_throttled else 3,
            budget_throttled=budget_throttled,
        )
    # S4_CRITICAL
    depth = ComputeDepth.DEEP if budget_throttled else ComputeDepth.FORENSIC_MAX
    return ElasticPolicy(
        tier=tier,
        sigma=sigma,
        compute_depth=depth,
        a_max_decay=0.99999,
        attr_ring_k=128,
        sensing_demand=SensingDemand.CAPTURE_ALL,
        conformal_alpha_mult=40.0,
        freeze_baseline_update=True,
        pin_entity_memory=True,
        recommend_deception=True,
        rollout_horizon=2 if budget_throttled else 5,
        budget_throttled=budget_throttled,
    )


@dataclass
class _EntitySeverityState:
    sigma: float = 0.0
    last_time: float = 0.0
    peak_sigma: float = 0.0
    recent_sources: Set[int] = field(default_factory=set)
    fanin_window_start: float = 0.0


class SeverityAdaptiveController:
    """Stateful, hysteresis-damped, DoS-capped elastic severity controller."""

    # Slow cool-down half-lives (seconds) prevent sleep-to-reset evasion.
    _COOLDOWN_HALF_LIFE_SEC: Dict[SeverityTier, float] = {
        SeverityTier.S0_AMBIENT: 10.0,
        SeverityTier.S1_WATCH: 120.0,
        SeverityTier.S2_ELEVATED: 1800.0,  # 30 min
        SeverityTier.S3_HIGH: 14400.0,  # 4 hr
        SeverityTier.S4_CRITICAL: 86400.0,  # 24 hr (or explicit analyst reset)
    }

    def __init__(
        self,
        *,
        alpha_up: float = 0.70,
        spread_kappa: float = 0.60,
        swarm_window_sec: float = 30.0,
        swarm_threshold: int = 8,
        deep_budget_per_sec: int = 50,
    ) -> None:
        self.alpha_up = alpha_up
        self.spread_kappa = spread_kappa
        self.swarm_window_sec = swarm_window_sec
        self.swarm_threshold = swarm_threshold
        self.deep_budget_per_sec = deep_budget_per_sec
        self._states: Dict[int, _EntitySeverityState] = {}
        self._budget_bucket: int = -1
        self._deep_used_in_bucket: int = 0

    def _decay(self, state: _EntitySeverityState, now: float) -> float:
        dt = max(0.0, now - state.last_time)
        if dt == 0.0 or state.sigma <= 0.0:
            return state.sigma
        tier = tier_from_score(state.sigma)
        half_life = self._COOLDOWN_HALF_LIFE_SEC[tier]
        lam = math.log(2.0) / half_life
        return state.sigma * math.exp(-lam * dt)

    def _update_fanin(self, state: _EntitySeverityState, src_hash: int, now: float) -> float:
        if now - state.fanin_window_start > self.swarm_window_sec:
            state.fanin_window_start = now
            state.recent_sources.clear()
        state.recent_sources.add(src_hash)
        count = len(state.recent_sources)
        if count <= 2:
            return 0.0
        # Smooth saturation approaching 1.0 as distinct sources exceed swarm_threshold
        return min(1.0, (count - 2) / max(1, self.swarm_threshold))

    def _check_deep_budget(self, now: float, asset_criticality: float, is_symbolic_critical: bool) -> bool:
        """Returns True if throttled by alert-storm DoS compute cap.

        Critical symbolic violations or high-value assets bypass throttling.
        """
        bucket = int(now)
        if bucket != self._budget_bucket:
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
        """Advance severity field for transition src -> dst and return (policy, clock_skew_flag)."""
        src_state = self._states.setdefault(src_hash, _EntitySeverityState(last_time=timestamp))
        dst_state = self._states.setdefault(dst_hash, _EntitySeverityState(last_time=timestamp))

        # 1) Decay existing states using slow tier-dependent half-lives
        src_sigma = self._decay(src_state, timestamp)
        dst_sigma_prev = self._decay(dst_state, timestamp)

        # 2) Swarm fan-in detection (distributed low-volume probes on target)
        swarm_signal = self._update_fanin(dst_state, src_hash, timestamp)

        # 3) Epistemic blind-spot awareness (missing telemetry never means safe)
        blindspot_bonus = 0.25 * max(0.0, 1.0 - max(0.0, min(1.0, observability_confidence)))

        # 4) Dual-clock skew tamper indicator (log backdating / replay / clock spoof)
        skew_flag = 1.0 if abs(event_time_skew_sec) > 300.0 else 0.0

        # 5) Combine evidence; cap pure unauthenticated probe noise unless crossing boundary/taint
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

        # Probe-noise ceiling: junk scans that don't cross trust boundary, carry taint,
        # or trigger symbolic invariants cannot force S4 breach mode on low-value assets.
        if (
            not crosses_trust_boundary
            and not has_sensitive_taint
            and inv_floor < 0.80
            and asset_criticality < 1.1
        ):
            weighted = min(weighted, 0.55)

        # 6) Causal blast-radius coupling (local -> tainted neighbor ONLY, never global!)
        coupled_from_src = self.spread_kappa * src_sigma if (crosses_trust_boundary or has_sensitive_taint) else 0.0
        candidate = max(weighted, inv_floor, coupled_from_src)

        # 7) Asymmetric hysteresis update
        if inv_floor >= 0.80:
            new_sigma = max(dst_sigma_prev, inv_floor)
        elif candidate >= dst_sigma_prev:
            new_sigma = self.alpha_up * candidate + (1.0 - self.alpha_up) * dst_sigma_prev
        else:
            new_sigma = dst_sigma_prev

        dst_state.sigma = max(0.0, min(1.0, new_sigma))
        dst_state.last_time = timestamp
        dst_state.peak_sigma = max(dst_state.peak_sigma, dst_state.sigma)
        src_state.sigma = src_sigma
        src_state.last_time = timestamp

        tier = tier_from_score(dst_state.sigma)
        throttled = False
        if tier in (SeverityTier.S3_HIGH, SeverityTier.S4_CRITICAL):
            throttled = self._check_deep_budget(timestamp, asset_criticality, inv_floor >= 0.80)

        return policy_for_tier(tier, dst_state.sigma, budget_throttled=throttled), skew_flag

    def get_sigma(self, entity_hash: int, now: float) -> float:
        st = self._states.get(entity_hash)
        if st is None:
            return 0.0
        return self._decay(st, now)
