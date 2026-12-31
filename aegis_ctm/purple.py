"""Purple Team & Ethical Hacker defensive validation utilities for Aegis-CTM.

Provides:
  1. Telemetry blind-spot / domain coverage auditor
  2. Evaluation metrics (Recall@FPR, PR-AUC, MCC, MTTD, QoA subgraph size)
  3. Adversary-emulation evasion-margin tester (chaff & timing jitter)
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Set, Tuple

from .engine import AlertBundle, AegisEngine
from .schema import Decision, Domain
from .synthetic import LabeledEvent


@dataclass(frozen=True)
class EvalMetrics:
    total_events: int
    total_attacks: int
    recall_at_fpr_1e_2: float
    recall_at_fpr_1e_3: float
    pr_auc: float
    mcc_at_gate: float
    fpr_at_gate: float
    recall_at_gate: float
    campaign_detection_rate: float
    mean_mttd_events: float
    mean_subgraph_nodes: float
    blindspot_events: int


def _recall_at_fpr(scores: List[float], labels: List[int], target_fpr: float) -> float:
    neg = sorted([s for s, y in zip(scores, labels) if y == 0], reverse=True)
    pos = [s for s, y in zip(scores, labels) if y == 1]
    if not neg or not pos:
        return 0.0
    k = max(0, min(len(neg) - 1, int(math.floor(target_fpr * len(neg)))))
    thr = neg[k]
    return sum(1 for s in pos if s > thr) / len(pos)


def _pr_auc(scores: List[float], labels: List[int]) -> float:
    pairs = sorted(zip(scores, labels), key=lambda x: x[0], reverse=True)
    total_pos = sum(labels)
    if total_pos == 0:
        return 0.0
    tp = fp = 0
    prev_rec = 0.0
    auc = 0.0
    for _, y in pairs:
        if y == 1:
            tp += 1
        else:
            fp += 1
        rec = tp / total_pos
        prec = tp / max(1, tp + fp)
        auc += (rec - prev_rec) * prec
        prev_rec = rec
    return auc


def _mcc(tp: int, fp: int, tn: int, fn: int) -> float:
    denom = math.sqrt(float((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)))
    if denom == 0.0:
        return 0.0
    return (tp * tn - fp * fn) / denom


def evaluate_stream(
    engine: AegisEngine,
    calib: List[LabeledEvent],
    test: List[LabeledEvent],
) -> Tuple[EvalMetrics, List[AlertBundle]]:
    """Run strict chronological calibration + streaming test evaluation."""
    for item in calib:
        engine.process_event(item.event)

    scores: List[float] = []
    labels: List[int] = []
    bundles: List[AlertBundle] = []
    tp = fp = tn = fn = 0
    blindspots = 0
    subgraph_sizes: List[int] = []

    campaign_events: Dict[str, List[int]] = {}
    campaign_first_hit: Dict[str, int] = {}

    for item in test:
        b = engine.process_event(item.event)
        bundles.append(b)
        pred = 1 if b.decision != Decision.AUTO_CLOSE else 0
        y = item.label
        scores.append(b.energy + (10.0 if any(h.severity >= 4 for h in b.hits) else 0.0))
        labels.append(y)
        if b.observability_confidence < 0.9:
            blindspots += 1
        if pred == 1:
            subgraph_sizes.append(len(b.subgraph_nodes))
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 1:
            fp += 1
        elif y == 0 and pred == 0:
            tn += 1
        else:
            fn += 1

        if y == 1:
            c = item.campaign
            campaign_events.setdefault(c, []).append(item.event.event_id)
            if pred == 1 and c not in campaign_first_hit:
                campaign_first_hit[c] = len(campaign_events[c]) - 1

    camp_det = len(campaign_first_hit) / max(1, len(campaign_events))
    mean_mttd = sum(campaign_first_hit.values()) / max(1, len(campaign_first_hit))

    metrics = EvalMetrics(
        total_events=len(test),
        total_attacks=sum(labels),
        recall_at_fpr_1e_2=_recall_at_fpr(scores, labels, 1e-2),
        recall_at_fpr_1e_3=_recall_at_fpr(scores, labels, 1e-3),
        pr_auc=_pr_auc(scores, labels),
        mcc_at_gate=_mcc(tp, fp, tn, fn),
        fpr_at_gate=fp / max(1, fp + tn),
        recall_at_gate=tp / max(1, tp + fn),
        campaign_detection_rate=camp_det,
        mean_mttd_events=mean_mttd,
        mean_subgraph_nodes=sum(subgraph_sizes) / max(1, len(subgraph_sizes)),
        blindspot_events=blindspots,
    )
    return metrics, bundles


def audit_telemetry_coverage(events: List[LabeledEvent]) -> Dict[str, object]:
    """Purple-team blind-spot report across all 9 defense domains."""
    seen_domains: Set[Domain] = set()
    low_obs_domains: Dict[str, int] = {}
    for item in events:
        seen_domains.add(item.event.domain)
        if item.event.observability_confidence < 0.8:
            name = item.event.domain.name
            low_obs_domains[name] = low_obs_domains.get(name, 0) + 1
    missing = [d.name for d in Domain if d not in seen_domains]
    return {
        "covered_domains": sorted(d.name for d in seen_domains),
        "missing_domains": sorted(missing),
        "low_observability_counts": low_obs_domains,
        "coverage_ratio": len(seen_domains) / len(Domain),
    }
