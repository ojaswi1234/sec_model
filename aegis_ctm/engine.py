"""End-to-end streaming Aegis-CTM defensive engine (v0.3).

Fixes audit findings:
  - Aligns ``prev_tier_k`` with ``policy_for_tier`` (supports full S4 K=128!).
  - Pins ONLY high-risk taint bits (never floods risk shard with benign LOW_PRIV/EXT_NET!).
  - Uses both ``src_taint`` and ``dst_taint`` cleanly across invariants & firewall.
  - Adds anticipatory forecasts for new OWASP/CI-CD/OAuth/BYOVD threat chains.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from .conformal import TrimmedConformalGate
from .invariants import (
    InvariantHit,
    blocks_baseline_update,
    evaluate_invariants,
    has_high_risk_taint,
)
from .memory import AttrEdge, BoundedEntityMemory
from .schema import CanonicalEvent, Decision, TaintBit
from .severity import (
    ElasticPolicy,
    SeverityAdaptiveController,
    policy_for_tier,
    tier_from_score,
)


def _chain_risk(src_taint: Tuple[float, ...], dst_taint: Tuple[float, ...], event: CanonicalEvent) -> float:
    risk = 0.0
    ext = max(src_taint[int(TaintBit.EXT_NET)], src_taint[int(TaintBit.UNTRUSTED_CONTENT)])
    ai = max(src_taint[int(TaintBit.AI_PROMPT_SURFACE)], src_taint[int(TaintBit.AI_TOOL_OUTPUT)])
    sens = max(
        src_taint[int(TaintBit.CRED_STORE)],
        src_taint[int(TaintBit.MEM_OR_LSASS)],
        src_taint[int(TaintBit.STAGING_ARCHIVE)],
        src_taint[int(TaintBit.DELEGATED_NHI_TOKEN)],
    )
    if (ext > 0.25 or ai > 0.25) and event.cap.touches_cred >= 0.5:
        risk += 1.5
    if sens > 0.25 and (event.cap.is_egress >= 0.5 or event.cap.is_log_sink_or_stdout >= 0.5):
        risk += 2.0
    if ext > 0.25 and event.cap.priv_delta >= 0.5:
        risk += 1.2
    if event.cap.is_honeytoken >= 0.5 or event.cap.touches_audit >= 0.8:
        risk += 2.5
    if event.cap.is_schema_hash_changed >= 0.5 or dst_taint[int(TaintBit.SCHEMA_DRIFT)] >= 0.5:
        risk += 2.2
    if event.cap.is_backup_or_hypervisor >= 0.5:
        risk += 2.0
    if event.cap.is_config_or_rules_surface >= 0.5 and ai > 0.25:
        risk += 2.0
    if event.cap.is_maker_checker_bypassed >= 0.5 or event.cap.is_test_env_to_prod_rail >= 0.5:
        risk += 2.5
    if event.cap.is_webhook_sig_unverified >= 0.5 or event.cap.is_accessibility_or_notif_hook >= 0.5:
        risk += 2.2
    if event.cap.is_dormant_reactivation >= 0.5 and event.cap.is_split_under_threshold >= 0.5:
        risk += 1.6
    if event.cap.is_encoded_or_packed >= 0.5 and event.cap.crosses_trust_boundary:
        risk += 0.8
    return risk


def _anticipatory_next_steps(taint: Tuple[float, ...], horizon: int) -> List[str]:
    if horizon <= 0:
        return []
    preds: List[str] = []
    if taint[int(TaintBit.ANDROID_A11Y_HOOK)] >= 0.25:
        preds.extend(["OTP_INTERCEPT_AND_IMPS_SWEEP (T1453)", "MULE_SPLIT_TRANSFER (MuleHunter)"])
    elif taint[int(TaintBit.MAKER_CHECKER_MISSING)] >= 0.25 or taint[int(TaintBit.CERT_OR_TEST_ENV_LEAK)] >= 0.25:
        preds.extend(["BULK_PAYOUT_DRAIN (MahaPay/PayFin)", "RECON_MISMATCH_COVERUP (UCO-IMPS)"])
    elif taint[int(TaintBit.UNSIGNED_WEBHOOK)] >= 0.25:
        preds.extend(["DUPLICATE_CREDIT_RACE (CWE-362)", "INSTANT_WITHDRAWAL_CASHOUT"])
    elif taint[int(TaintBit.BACKUP_OR_EDR_TAMPER)] >= 0.25:
        preds.extend(["RANSOMWARE_IMPACT (T1486)", "DATA_EXTORTION_EXFIL (T1567)"])
    elif taint[int(TaintBit.MUTABLE_REF_SHIFT)] >= 0.25 or taint[int(TaintBit.DELEGATED_NHI_TOKEN)] >= 0.25:
        preds.extend(["BULK_SAAS_EXPORT (T1119)", "CI_LOG_OR_EGRESS_EXFIL (T1567)"])
    elif taint[int(TaintBit.RULES_TAMPERED)] >= 0.25 or taint[int(TaintBit.SCHEMA_DRIFT)] >= 0.25:
        preds.extend(["PERSISTENT_AGENT_HIJACK (ASI03)", "CREDENTIAL_EXFIL (ASI02/T1552)"])
    elif max(taint[int(TaintBit.CRED_STORE)], taint[int(TaintBit.MEM_OR_LSASS)]) >= 0.25:
        preds.extend(["EXFIL_EGRESS (T1041)", "LATERAL_MOVEMENT (T1021)"])
    elif max(taint[int(TaintBit.AI_PROMPT_SURFACE)], taint[int(TaintBit.AI_TOOL_OUTPUT)]) >= 0.25:
        preds.extend(["MEMORY_OR_RULES_POISON (ASI06)", "CREDENTIAL_ACCESS (T1552)"])
    elif max(taint[int(TaintBit.EXT_NET)], taint[int(TaintBit.UNTRUSTED_CONTENT)]) >= 0.25:
        preds.extend(["PRIV_ESC_OR_INJECT (T1055/T1068)", "CREDENTIAL_ACCESS (T1003)"])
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

        prev_sigma = self.severity.get_sigma(event.dst.key_hash, event.timestamp)
        prev_pol = policy_for_tier(tier_from_score(prev_sigma), prev_sigma)

        src_taint, dst_taint, delta_surprise, _, churn = self.memory.update(
            event,
            a_max_fast=prev_pol.a_max_decay,
            a_max_slow=max(0.9999, prev_pol.a_max_decay),
            attr_ring_k=prev_pol.attr_ring_k,
        )

        neural_e = self.neural_scorer(event, dst_taint, delta_surprise) if self.neural_scorer else delta_surprise
        chain_e = _chain_risk(src_taint, dst_taint, event)
        mule_e = 2.0 * self.memory.mule_burst_score(event.src.key_hash)
        churn_e = 0.5 * math.log1p(max(0.0, churn - 5.0)) if churn > 5.0 else 0.0
        energy = neural_e + chain_e + mule_e + churn_e

        hits = evaluate_invariants(event, src_taint, dst_taint)
        crit_hit = any(h.severity >= 4 for h in hits)

        dst_slot = self.memory.get(event.dst.key_hash)
        stage_bonus = 0.08 * (len(dst_slot.stages_seen) if dst_slot else 0)
        high_risk_taint = has_high_risk_taint(src_taint, 0.25) or has_high_risk_taint(dst_taint, 0.25)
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
            has_sensitive_taint=high_risk_taint,
            event_time_skew_sec=event.clock_skew_sec,
        )

        # Pin ONLY high-risk taint / escalated incidents (prevents 99% benign shard saturation!)
        if policy.pin_entity_memory or high_risk_taint:
            self.memory.pin(event.dst.key_hash, risk_score=policy.sigma)
            if has_high_risk_taint(src_taint, 0.25):
                self.memory.pin(event.src.key_hash, risk_score=policy.sigma)

        blocked = policy.freeze_baseline_update or blocks_baseline_update(
            hits, src_taint, energy, self.guard_threshold, dst_taint=dst_taint
        )
        self.conformal.add_benign_score(energy, blocked_by_firewall=blocked)

        decision, p_val, _ = self.conformal.decide(
            energy,
            alpha_mult=policy.conformal_alpha_mult,
            critical_invariant_hit=crit_hit,
            any_invariant_hit=bool(hits),
        )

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
                anticipated = _anticipatory_next_steps(
                    tuple(max(a, b) for a, b in zip(src_taint, dst_taint)),
                    policy.rollout_horizon,
                )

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
