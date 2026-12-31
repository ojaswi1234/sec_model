"""End-to-end streaming Aegis-CTM defensive engine.

Wires together:
  1. Canonical OCSF event input (9 domains, dual clocks, epistemic confidence)
  2. Bounded two-tier Delta-CfC entity memory + monotonic taint + QoA ring-buffer
  3. Auditable MITRE ATT&CK / D3FEND symbolic invariant firewall
  4. Severity-Adaptive Elastic Controller (S0-S4, hysteresis, DoS cap, swarm)
  5. Trimmed-quantile adaptive conformal alert gate (scoped alpha multiplier)
  6. Compact alert bundle (QoA subgraph, minimal-cut suggestion, anticipatory hint)
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from .conformal import TrimmedConformalGate
from .invariants import InvariantHit, blocks_baseline_update, evaluate_invariants
from .memory import AttrEdge, BoundedEntityMemory
from .schema import CanonicalEvent, Decision, TaintBit
from .severity import ElasticPolicy, SeverityAdaptiveController


def _chain_risk(taint: Tuple[float, ...], event: CanonicalEvent) -> float:
    """Compact taint-to-capability cross-boundary risk score."""
    risk = 0.0
    ext = max(taint[int(TaintBit.EXT_NET)], taint[int(TaintBit.UNTRUSTED_CONTENT)])
    ai = max(taint[int(TaintBit.AI_PROMPT_SURFACE)], taint[int(TaintBit.AI_TOOL_OUTPUT)])
    sens = max(taint[int(TaintBit.CRED_STORE)], taint[int(TaintBit.MEM_OR_LSASS)], taint[int(TaintBit.STAGING_ARCHIVE)])
    if (ext > 0.25 or ai > 0.25) and event.cap.touches_cred >= 0.5:
        risk += 1.5
    if sens > 0.25 and event.cap.is_egress >= 0.5:
        risk += 2.0
    if ext > 0.25 and event.cap.priv_delta >= 0.5:
        risk += 1.2
    if event.cap.is_honeytoken >= 0.5:
        risk += 2.5
    if event.cap.touches_audit >= 0.8:
        risk += 2.5
    if event.cap.is_encoded_or_packed >= 0.5 and event.cap.crosses_trust_boundary:
        risk += 0.8
    return risk


def _anticipatory_next_steps(taint: Tuple[float, ...], horizon: int) -> List[str]:
    """Symbolic fallback anticipatory kill-chain forecast when running without neural rollout."""
    if horizon <= 0:
        return []
    preds: List[str] = []
    ext = max(taint[int(TaintBit.EXT_NET)], taint[int(TaintBit.UNTRUSTED_CONTENT)])
    ai = max(taint[int(TaintBit.AI_PROMPT_SURFACE)], taint[int(TaintBit.AI_TOOL_OUTPUT)])
    cred = max(taint[int(TaintBit.CRED_STORE)], taint[int(TaintBit.MEM_OR_LSASS)])
    lat = taint[int(TaintBit.LATERAL_HOP)]

    if cred >= 0.25:
        preds.extend(["EXFIL_EGRESS (T1041)", "LATERAL_MOVEMENT (T1021)"])
    elif ai >= 0.25:
        preds.extend(["PERSISTENCE_OR_POLICY_MOD (T1547)", "CREDENTIAL_ACCESS (T1552)"])
    elif ext >= 0.25:
        preds.extend(["PRIV_ESC_OR_INJECT (T1055/T1068)", "CREDENTIAL_ACCESS (T1003)"])
    elif lat >= 0.25:
        preds.extend(["STAGING_ARCHIVE (T1560)", "EXFIL_EGRESS (T1041)"])
    return preds[: max(1, horizon)]


@dataclass(frozen=True)
class AlertBundle:
    event_id: int
    decision: Decision
    energy: float
    p_value: float
    policy: ElasticPolicy
    hits: List[InvariantHit]
    clock_skew_flag: float
    observability_confidence: float
    firewall_blocked_update: bool
    subgraph_nodes: List[int] = field(default_factory=list)
    subgraph_edges: List[AttrEdge] = field(default_factory=list)
    minimal_cut_entity: Optional[int] = None
    anticipated_next_steps: List[str] = field(default_factory=list)


class AegisEngine:
    """Streaming unified Blue/Purple engine combining all Aegis-CTM pillars."""

    def __init__(
        self,
        *,
        memory: Optional[BoundedEntityMemory] = None,
        severity: Optional[SeverityAdaptiveController] = None,
        conformal: Optional[TrimmedConformalGate] = None,
        neural_scorer: Optional[Callable[[CanonicalEvent, Tuple[float, ...], float], float]] = None,
        guard_threshold: float = 2.0,
    ) -> None:
        self.memory = memory or BoundedEntityMemory()
        self.severity = severity or SeverityAdaptiveController()
        self.conformal = conformal or TrimmedConformalGate()
        self.neural_scorer = neural_scorer
        self.guard_threshold = guard_threshold
        self.processed_events: int = 0
        self.alerts_escalated: int = 0

    def process_event(self, event: CanonicalEvent) -> AlertBundle:
        self.processed_events += 1

        # Peek current severity to pick elastic retention & attribution K for this event
        prev_sigma = self.severity.get_sigma(event.dst.key_hash, event.timestamp)
        prev_tier_k = 4 if prev_sigma < 0.20 else (8 if prev_sigma < 0.40 else (16 if prev_sigma < 0.65 else 32))
        prev_a_fast = 0.99 if prev_sigma < 0.20 else (0.999 if prev_sigma < 0.65 else 0.9999)
        prev_a_slow = 0.9999 if prev_sigma < 0.40 else 0.99999

        # 1) Memory + monotonic taint propagation + ring-buffer
        src_taint, dst_taint, delta_surprise, taint_delta, churn = self.memory.update(
            event,
            a_max_fast=prev_a_fast,
            a_max_slow=prev_a_slow,
            attr_ring_k=prev_tier_k,
        )

        # 2) Compute anomaly energy (pluggable learned JEPA scorer or zero-dep baseline)
        if self.neural_scorer is not None:
            neural_e = self.neural_scorer(event, dst_taint, delta_surprise)
        else:
            neural_e = delta_surprise
        chain_e = _chain_risk(dst_taint, event)
        churn_e = 0.5 * math.log1p(max(0.0, churn - 5.0)) if churn > 5.0 else 0.0
        energy = neural_e + chain_e + churn_e

        # 3) Auditable symbolic invariant firewall
        hits = evaluate_invariants(event, src_taint, dst_taint)
        crit_hit = any(h.severity >= 4 for h in hits)

        # 4) Severity-adaptive elastic controller (S0-S4)
        dst_slot = self.memory.get(event.dst.key_hash)
        stage_bonus = 0.08 * (len(dst_slot.stages_seen) if dst_slot else 0)
        has_sens_taint = any(t >= 0.25 for t in src_taint) or any(t >= 0.25 for t in dst_taint)
        anomaly_norm = max(0.0, min(1.0, energy / 4.0))

        policy, skew_flag = self.severity.step(
            src_hash=event.src.key_hash,
            dst_hash=event.dst.key_hash,
            timestamp=event.timestamp,
            anomaly_norm=anomaly_norm,
            hits=hits,
            asset_criticality=event.dst.criticality,
            killchain_stage_bonus=min(0.40, stage_bonus),
            observability_confidence=event.observability_confidence,
            crosses_trust_boundary=event.cap.crosses_trust_boundary,
            has_sensitive_taint=has_sens_taint,
            event_time_skew_sec=event.clock_skew_sec,
        )

        # Pin high-severity/tainted entities in protected risk shard (anti-PID-spray)
        if policy.pin_entity_memory or has_sens_taint:
            self.memory.pin(event.dst.key_hash)
            if has_sens_taint:
                self.memory.pin(event.src.key_hash)

        # 5) Adaptation firewall (prevents poisoning of calibration buffer)
        blocked = policy.freeze_baseline_update or blocks_baseline_update(
            hits, src_taint, energy, self.guard_threshold
        )
        self.conformal.add_benign_score(energy, blocked_by_firewall=blocked)

        # 6) Scoped trimmed-quantile conformal alert gate
        decision, p_val, _ = self.conformal.decide(
            energy,
            alpha_mult=policy.conformal_alpha_mult,
            critical_invariant_hit=crit_hit,
            any_invariant_hit=bool(hits),
        )

        # 7) Elastic forensic enrichment (skip expensive backtracking on quiet S0!)
        nodes: List[int] = []
        edges: List[AttrEdge] = []
        min_cut: Optional[int] = None
        anticipated: List[str] = []

        if decision != Decision.AUTO_CLOSE or policy.tier >= 2:
            self.alerts_escalated += 1
            nodes, edges = self.memory.backtrack_subgraph(
                event.dst.key_hash,
                max_depth=6,
                max_nodes=min(25, max(8, policy.attr_ring_k)),
            )
            if policy.tier >= 2:
                min_cut = self.memory.suggest_minimal_cut(event.dst.key_hash)
                anticipated = _anticipatory_next_steps(dst_taint, policy.rollout_horizon)

        return AlertBundle(
            event_id=event.event_id,
            decision=decision,
            energy=energy,
            p_value=p_val,
            policy=policy,
            hits=hits,
            clock_skew_flag=skew_flag,
            observability_confidence=event.observability_confidence,
            firewall_blocked_update=blocked,
            subgraph_nodes=nodes,
            subgraph_edges=edges,
            minimal_cut_entity=min_cut,
            anticipated_next_steps=anticipated,
        )
