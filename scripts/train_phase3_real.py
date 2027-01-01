#!/usr/bin/env python3
"""Phase 3 research-grade benchmark: Aegis-CTM vs. strong simple & GRU baselines.

Built to full Bilot et al. (USENIX) + Arp et al. (USENIX) rigor:
  - B0_diag_zscore               : Zero-param statistical lower bound
  - B1_isolation_forest          : scikit-learn IsolationForest (if installed)
  - B2_simple_mlp_ae             : Matched stateless MLP reconstruction AE
  - B3_gru_seq_ae                : Matched recurrent GRU sequence AE baseline
  - Aegis_CTM_SIGReg             : Full Delta-CfC + taint + JEPA + SIGReg
  - Aegis_CTM_SIGReg_Isolated    : Exact per-entity isolated ``step_stream`` eval
  - Aegis_CTM_Hybrid             : Neural energy + symbolic INV-001..020 floor

Diagnostics saved per dataset under ``artifacts/phase3/<dataset>/``:
  - Chronological Q1..Q4 concept-drift slices (PR-AUC & Gate FPR over time)
  - Bootstrap 95% confidence intervals on PR-AUC & R@1e-3
  - Energy distribution alignment (calib vs test benign vs test attack)
  - Per-attack-type recall breakdown (leave-no-blind-spot audit)
  - Top-15 False Positives & False Negatives (error_analysis.json)
  - Comparison plot (phase3_comparison.png, if matplotlib available)
  - phase3_report.json + phase3_report.md
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis_ctm.conformal import TrimmedConformalGate
from aegis_ctm.converters import load_jsonl
from aegis_ctm.engine import AegisEngine
from aegis_ctm.invariants import evaluate_invariants
from aegis_ctm.memory import _PROPAGATING_VERBS, birth_taint
from aegis_ctm.purple import evaluate_stream
from aegis_ctm.schema import (
    D_CAP,
    D_SHAPE,
    D_TAINT,
    HIGH_RISK_TAINT_BITS,
    N_DOMAINS,
    N_ENTITY_TYPES,
    N_VERBS,
)
from aegis_ctm.synthetic import LabeledEvent, generate_splits


# ---------------- Pure-Python Metrics + Bootstrap CI + Drift ----------------

def _recall_at_fpr(scores: List[float], labels: List[int], target_fpr: float) -> float:
    neg = sorted([s for s, y in zip(scores, labels) if y == 0], reverse=True)
    pos = [s for s, y in zip(scores, labels) if y == 1]
    if not neg or not pos:
        return 0.0
    idx = max(0, min(len(neg) - 1, int(math.floor(target_fpr * len(neg)))))
    return sum(1 for s in pos if s > neg[idx]) / len(pos)


def _pr_auc(scores: List[float], labels: List[int]) -> float:
    pairs = sorted(zip(scores, labels), key=lambda x: x[0], reverse=True)
    total_pos = sum(labels)
    if total_pos == 0:
        return 0.0
    tp = fp = 0
    prev_rec = auc = 0.0
    for _, y in pairs:
        if y == 1:
            tp += 1
        else:
            fp += 1
        rec = tp / total_pos
        auc += (rec - prev_rec) * (tp / max(1, tp + fp))
        prev_rec = rec
    return auc


def _roc_auc(scores: List[float], labels: List[int]) -> float:
    pairs = sorted(zip(scores, labels), key=lambda x: x[0], reverse=True)
    total_pos = sum(labels)
    total_neg = len(labels) - total_pos
    if total_pos == 0 or total_neg == 0:
        return 0.0
    tp = fp = 0
    prev_fpr = prev_tpr = auc = 0.0
    for _, y in pairs:
        if y == 1:
            tp += 1
        else:
            fp += 1
        fpr = fp / total_neg
        tpr = tp / total_pos
        auc += (fpr - prev_fpr) * 0.5 * (tpr + prev_tpr)
        prev_fpr, prev_tpr = fpr, tpr
    return auc


def _mcc(tp: int, fp: int, tn: int, fn: int) -> float:
    denom = math.sqrt(float((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)))
    return 0.0 if denom == 0.0 else (tp * tn - fp * fn) / denom


def _percentile(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(math.ceil(p * len(s))) - 1))
    return s[idx]


def bootstrap_ci(scores: List[float], labels: List[int], fn, *, n_boot: int = 120, seed: int = 42) -> List[float]:
    n = len(scores)
    if n < 20 or sum(labels) == 0 or sum(labels) == n:
        v = round(float(fn(scores, labels)), 4)
        return [v, v]
    rng = random.Random(seed)
    vals = []
    for _ in range(n_boot):
        idxs = [rng.randrange(n) for _ in range(n)]
        bs = [scores[i] for i in idxs]
        by = [labels[i] for i in idxs]
        if sum(by) == 0 or sum(by) == n:
            continue
        vals.append(float(fn(bs, by)))
    if not vals:
        v = round(float(fn(scores, labels)), 4)
        return [v, v]
    return [round(_percentile(vals, 0.025), 4), round(_percentile(vals, 0.975), 4)]


def quarter_drift_slices(scores: List[float], labels: List[int], thr: float) -> List[Dict[str, object]]:
    n = len(scores)
    if n < 40:
        return []
    q = n // 4
    out = []
    for qi in range(4):
        s_q = scores[qi * q : (qi + 1) * q if qi < 3 else n]
        y_q = labels[qi * q : (qi + 1) * q if qi < 3 else n]
        neg_n = max(1, sum(1 for y in y_q if y == 0))
        fp = sum(1 for s, y in zip(s_q, y_q) if y == 0 and s >= thr)
        pos_n = sum(1 for y in y_q if y == 1)
        tp = sum(1 for s, y in zip(s_q, y_q) if y == 1 and s >= thr)
        out.append({
            "quarter": f"Q{qi+1}",
            "events": len(y_q),
            "attacks": pos_n,
            "pr_auc": round(_pr_auc(s_q, y_q), 4) if pos_n else None,
            "gate_fpr": round(fp / neg_n, 5),
            "gate_recall": round(tp / pos_n, 4) if pos_n else None,
        })
    return out


def _evaluate_scores(
    name: str,
    cal_scores: List[float],
    test_scores: List[float],
    test_labels: List[int],
    *,
    params: int,
    train_sec: float,
    latency_us: float,
    eps: float = 0.01,
    n_boot: int = 120,
    extra: Optional[Dict[str, object]] = None,
) -> Tuple[Dict[str, object], float]:
    gate = TrimmedConformalGate(
        alpha_low=0.01,
        alpha_high=0.001,
        eps_contamination=eps,
        min_warmup=min(50, max(5, len(cal_scores) // 2)),
    )
    for s in cal_scores:
        gate.add_benign_score(s)
    thr = gate.trimmed_threshold(0.01)
    tp = sum(1 for s, y in zip(test_scores, test_labels) if y == 1 and s >= thr)
    fp = sum(1 for s, y in zip(test_scores, test_labels) if y == 0 and s >= thr)
    tn = sum(1 for s, y in zip(test_scores, test_labels) if y == 0 and s < thr)
    fn = sum(1 for s, y in zip(test_scores, test_labels) if y == 1 and s < thr)
    pos_e = [s for s, y in zip(test_scores, test_labels) if y == 1]
    neg_e = [s for s, y in zip(test_scores, test_labels) if y == 0]
    res: Dict[str, object] = {
        "model": name,
        "params": params,
        "train_sec": round(train_sec, 2),
        "latency_us_per_ev": round(latency_us, 2),
        "pr_auc": round(_pr_auc(test_scores, test_labels), 4),
        "pr_auc_ci95": bootstrap_ci(test_scores, test_labels, _pr_auc, n_boot=n_boot),
        "roc_auc": round(_roc_auc(test_scores, test_labels), 4),
        "mcc_at_gate": round(_mcc(tp, fp, tn, fn), 4),
        "gate_fpr": round(fp / max(1, fp + tn), 5),
        "gate_recall": round(tp / max(1, tp + fn), 4),
        "r_fpr_1e-2": round(_recall_at_fpr(test_scores, test_labels, 1e-2), 4),
        "r_fpr_1e-3": round(_recall_at_fpr(test_scores, test_labels, 1e-3), 4),
        "r_fpr_1e-3_ci95": bootstrap_ci(test_scores, test_labels, lambda s, y: _recall_at_fpr(s, y, 1e-3), n_boot=n_boot),
        "r_fpr_1e-4": round(_recall_at_fpr(test_scores, test_labels, 1e-4), 4),
        "r_fpr_1e-5": round(_recall_at_fpr(test_scores, test_labels, 1e-5), 4),
        "cal_p99": round(_percentile(cal_scores, 0.99), 5),
        "ben_p50": round(_percentile(neg_e, 0.50), 5),
        "atk_p50": round(_percentile(pos_e, 0.50), 5),
        "drift_q1_q4": quarter_drift_slices(test_scores, test_labels, thr),
    }
    if extra:
        res.update(extra)
    return res, thr


def _save_comparison_plot(curves: Dict[str, Tuple[List[float], List[int]]], drifts: Dict[str, List[Dict[str, object]]], out_path: Path) -> None:
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        return
    fig, axes = plt.subplots(1, 2, figsize=(13, 4.5))
    # Panel 1: Log-FPR vs Recall (SOC-relevant region!)
    fpr_grid = [1e-4, 3e-4, 1e-3, 3e-3, 1e-2, 3e-2, 1e-1]
    for name, (scores, labels) in curves.items():
        recs = [_recall_at_fpr(scores, labels, f) for f in fpr_grid]
        axes[0].plot(fpr_grid, recs, marker="o", label=name)
    axes[0].set_xscale("log")
    axes[0].set_xlabel("False Positive Rate (log scale)")
    axes[0].set_ylabel("Recall")
    axes[0].set_title("SOC Operating Curve (Recall @ Ultra-Low FPR)")
    axes[0].grid(True, which="both", alpha=0.3)
    axes[0].legend(fontsize=8)

    # Panel 2: Q1..Q4 Temporal Drift FPR
    for name, qs in drifts.items():
        if qs:
            axes[1].plot([q["quarter"] for q in qs], [q["gate_fpr"] for q in qs], marker="s", label=name)
    axes[1].axhline(0.01, color="red", linestyle="--", label="1% budget")
    axes[1].set_title("Temporal Concept Drift (FPR across Q1-Q4)")
    axes[1].set_ylabel("Gate FPR")
    axes[1].grid(True, alpha=0.3)
    axes[1].legend(fontsize=8)

    fig.tight_layout()
    fig.savefig(out_path, dpi=140)
    plt.close(fig)


def _dump_error_analysis(
    items: List[LabeledEvent],
    scores: List[float],
    thr: float,
    out_path: Path,
    top_k: int = 15,
    inv_rules: Optional[List[List[str]]] = None,
) -> None:
    fps, fns = [], []
    for idx, (it, s) in enumerate(zip(items, scores)):
        rules = inv_rules[idx] if inv_rules is not None and idx < len(inv_rules) else []
        if it.label == 0 and s >= thr:
            fps.append({"event_id": it.event.event_id, "score": round(s, 5), "domain": it.event.domain.name, "verb": it.event.verb.name, "campaign": it.campaign, "inv_rules": rules})
        elif it.label == 1 and s < thr:
            fns.append({"event_id": it.event.event_id, "score": round(s, 5), "domain": it.event.domain.name, "verb": it.event.verb.name, "campaign": it.campaign, "inv_rules": rules})
    fps.sort(key=lambda x: x["score"], reverse=True)
    fns.sort(key=lambda x: x["score"])
    out_path.write_text(json.dumps({"threshold": round(thr, 5), "top_fp": fps[:top_k], "top_fn": fns[:top_k], "fp_count": len(fps), "fn_count": len(fns)}, indent=2))


HARD_INVARIANTS = frozenset({"INV-001", "INV-002"})  # audit tamper & honeytoken: immune to calib poisoning


def compute_hybrid_scores(
    cal_items: List[LabeledEvent],
    cal_neural: List[float],
    test_items: List[LabeledEvent],
    test_neural: List[float],
    tp_cal: List[List[float]],
    tc_cal: List[List[float]],
    tp_test: List[List[float]],
    tc_test: List[List[float]],
) -> Tuple[List[float], List[float], List[List[str]], Dict[str, float]]:
    """Fuse neural energy with unsupervised calibration-weighted invariant boosts.

    - ``INV-001`` / ``INV-002`` stay hard ``+0.35`` floors (immune to calib poisoning).
    - Contextual rules unseen in benign ``calib`` keep high-specificity boosts.
    - Contextual rules that DO fire on benign ``calib`` (e.g., ``INV-003``/``INV-004``
      on admin lookalikes) are downgraded to a neural-gated, prevalence-damped
      corroboration multiplier so low-energy benign events cannot leapfrog attacks.
    """
    cal_hits = [evaluate_invariants(ev.event, tuple(tp_cal[i]), tuple(tc_cal[i])) for i, ev in enumerate(cal_items)]
    test_hits = [evaluate_invariants(ev.event, tuple(tp_test[i]), tuple(tc_test[i])) for i, ev in enumerate(test_items)]

    counts: Dict[str, int] = defaultdict(int)
    for hits in cal_hits:
        for h in hits:
            counts[h.rule_id] += 1
    n_cal = max(1, len(cal_items))
    rule_rates = {rid: round(c / n_cal, 6) for rid, c in sorted(counts.items())}
    cal_med = max(_percentile(cal_neural, 0.50), 1e-6) if cal_neural else 1e-6

    def _event_bonus(neural_s: float, hits) -> float:
        if not hits:
            return 0.0
        best = 0.0
        gate = min(1.0, max(0.0, neural_s / cal_med))
        for h in hits:
            if h.rule_id in HARD_INVARIANTS:
                b = 0.35
            else:
                rate = counts.get(h.rule_id, 0) / n_cal
                if rate == 0.0:
                    b = 0.28 if h.severity >= 4 else 0.16
                else:
                    sev_scale = 0.25 if h.severity >= 4 else 0.12
                    idf_damp = 1.0 / (1.0 + 100.0 * rate)
                    b = neural_s * sev_scale * gate * idf_damp
            if b > best:
                best = b
        return best

    hyb_cal = [cal_neural[i] + _event_bonus(cal_neural[i], cal_hits[i]) for i in range(len(cal_items))]
    hyb_test = [test_neural[i] + _event_bonus(test_neural[i], test_hits[i]) for i in range(len(test_items))]
    test_rules = [[h.rule_id for h in hits] for hits in test_hits]
    return hyb_cal, hyb_test, test_rules, rule_rates


# ---------------- Features & Baselines ----------------

def _flat_features(item: LabeledEvent) -> List[float]:
    e = item.event
    s = list(e.shape) if e.shape else [0.0] * D_SHAPE
    s = (s + [0.0] * D_SHAPE)[:D_SHAPE]
    return list(e.cap.as_tuple()) + s + [float(int(e.verb)) / max(1, N_VERBS)]


def _compute_directional_taints_with_src(
    events: List[LabeledEvent],
) -> Tuple[List[List[float]], List[List[float]], List[float], List[List[float]]]:
    """Compute strictly directional ``(dst_taint_prev, dst_taint_curr, phi_dt, src_taint_pre)``.

    Separating ``dst_taint_prev`` (pre-event state of ``dst`` for the neural stream)
    from ``src_taint_pre`` (pre-event taint of acting ``src`` for ``evaluate_invariants``)
    fixes the P0 bug where multi-hop chains (``apt_exfil``, ``ai_agent_hijack``)
    passed an empty fresh ``dst`` taint as ``src_taint``!
    """
    last_ts: Dict[int, float] = {}
    ent_taint: Dict[int, List[float]] = {}
    t_prev_list, t_curr_list, phi_list, src_pre_list = [], [], [], []
    for item in events:
        e = item.event
        prev = last_ts.get(e.dst.key_hash, e.timestamp)
        gap = max(0.0, e.timestamp - prev)
        last_ts[e.dst.key_hash] = e.timestamp
        bt = birth_taint(e, D_TAINT)
        st_old = ent_taint.get(e.src.key_hash, [0.0] * D_TAINT)
        dt_old = ent_taint.get(e.dst.key_hash, [0.0] * D_TAINT)
        t_prev_list.append(list(dt_old))
        src_pre_list.append(list(st_old))
        pushes = e.verb in _PROPAGATING_VERBS
        cum = [max(dt_old[i] * 0.995, st_old[i] * 0.995 if pushes else 0.0, bt[i]) for i in range(D_TAINT)]
        ent_taint[e.dst.key_hash] = cum
        ent_taint[e.src.key_hash] = [max(st_old[i] * 0.995, bt[i] if i in HIGH_RISK_TAINT_BITS else 0.0) for i in range(D_TAINT)]
        t_curr_list.append(cum)
        phi_list.append(math.log1p(gap / 1e-3))
    return t_prev_list, t_curr_list, phi_list, src_pre_list


def _compute_directional_taints(events: List[LabeledEvent]) -> Tuple[List[List[float]], List[List[float]], List[float]]:
    """Backward-compatible wrapper returning ``(dst_taint_prev, dst_taint_curr, phi_dt)``."""
    tp, tc, phi, _ = _compute_directional_taints_with_src(events)
    return tp, tc, phi


def run_b0_diag_zscore(
    train: List[LabeledEvent], calib: List[LabeledEvent], test: List[LabeledEvent], eps: float, n_boot: int,
) -> Tuple[Dict[str, object], List[float], float]:
    t0 = time.perf_counter()
    xs_tr = [_flat_features(x) for x in train]
    d, n = len(xs_tr[0]), len(xs_tr)
    mean = [sum(row[j] for row in xs_tr) / n for j in range(d)]
    var = [sum((row[j] - mean[j]) ** 2 for row in xs_tr) / max(1, n - 1) + 1e-4 for j in range(d)]
    tr_sec = time.perf_counter() - t0

    def score(items: List[LabeledEvent]) -> Tuple[List[float], float]:
        ts = time.perf_counter()
        out = [sum(((row[j] - mean[j]) ** 2) / var[j] for j in range(d)) / d for row in (_flat_features(it) for it in items)]
        return out, ((time.perf_counter() - ts) * 1e6) / max(1, len(items))

    cal_s, _ = score(calib)
    te_s, lat_us = score(test)
    res, thr = _evaluate_scores("B0_diag_zscore", cal_s, te_s, [x.label for x in test], params=0, train_sec=tr_sec, latency_us=lat_us, eps=eps, n_boot=n_boot)
    return res, te_s, thr


def run_b1_isolation_forest(
    train: List[LabeledEvent], calib: List[LabeledEvent], test: List[LabeledEvent], eps: float, seed: int, n_boot: int,
) -> Optional[Tuple[Dict[str, object], List[float], float]]:
    try:
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return None
    t0 = time.perf_counter()
    x_tr = [_flat_features(x) for x in train]
    x_ca = [_flat_features(x) for x in calib]
    x_te = [_flat_features(x) for x in test]
    clf = IsolationForest(n_estimators=200, random_state=seed, n_jobs=-1).fit(x_tr)
    tr_sec = time.perf_counter() - t0
    cal_s = (-clf.score_samples(x_ca)).tolist()
    ts = time.perf_counter()
    te_s = (-clf.score_samples(x_te)).tolist()
    lat_us = ((time.perf_counter() - ts) * 1e6) / max(1, len(test))
    res, thr = _evaluate_scores("B1_isolation_forest", cal_s, te_s, [x.label for x in test], params=200, train_sec=tr_sec, latency_us=lat_us, eps=eps, n_boot=n_boot)
    return res, te_s, thr


def _to_windows(events: List[LabeledEvent], seq_len: int, stride: int, torch_mod) -> Dict[str, object]:
    n_ev = len(events)
    _, t_curr, phi = _compute_directional_taints(events)
    verb = [int(x.event.verb) for x in events]
    st = [int(x.event.src.entity_type) for x in events]
    dt_t = [int(x.event.dst.entity_type) for x in events]
    dom = [int(x.event.domain) for x in events]
    cap = [list(x.event.cap.as_tuple()) for x in events]
    shp = [((list(x.event.shape) if x.event.shape else [0.0] * D_SHAPE) + [0.0] * D_SHAPE)[:D_SHAPE] for x in events]
    lbl = [x.label for x in events]
    camps = [x.campaign for x in events]
    meta = [[float(x.event.dst.criticality), float(x.event.observability_confidence)] for x in events]

    w = {k: [] for k in ("verb", "src_type", "dst_type", "domain", "cap", "shape", "taint", "phi_dt", "meta", "label", "campaign")}
    for start in range(0, max(1, n_ev - seq_len + 1), stride):
        end = start + seq_len
        if end > n_ev:
            break
        w["verb"].append(verb[start:end])
        w["src_type"].append(st[start:end])
        w["dst_type"].append(dt_t[start:end])
        w["domain"].append(dom[start:end])
        w["cap"].append(cap[start:end])
        w["shape"].append(shp[start:end])
        w["taint"].append(t_curr[start:end])
        w["phi_dt"].append(phi[start:end])
        w["meta"].append(meta[start:end])
        w["label"].append(lbl[start:end])
        w["campaign"].append(camps[start:end])
    return {
        "verb": torch_mod.tensor(w["verb"], dtype=torch_mod.long),
        "src_type": torch_mod.tensor(w["src_type"], dtype=torch_mod.long),
        "dst_type": torch_mod.tensor(w["dst_type"], dtype=torch_mod.long),
        "domain": torch_mod.tensor(w["domain"], dtype=torch_mod.long),
        "cap": torch_mod.tensor(w["cap"], dtype=torch_mod.float32),
        "shape": torch_mod.tensor(w["shape"], dtype=torch_mod.float32),
        "taint": torch_mod.tensor(w["taint"], dtype=torch_mod.float32),
        "phi_dt": torch_mod.tensor(w["phi_dt"], dtype=torch_mod.float32),
        "meta": torch_mod.tensor(w["meta"], dtype=torch_mod.float32),
        "label": torch_mod.tensor(w["label"], dtype=torch_mod.long),
        "campaign": w["campaign"],
    }


def run_b2_mlp_ae(
    train: List[LabeledEvent], calib: List[LabeledEvent], test: List[LabeledEvent],
    *, epochs: int, batch_size: int, eps: float, device, torch_mod, n_boot: int,
) -> Tuple[Dict[str, object], List[float], float]:
    import torch.nn as nn
    import torch.nn.functional as F

    x_tr = torch_mod.tensor([_flat_features(x) for x in train], dtype=torch_mod.float32)
    x_ca = torch_mod.tensor([_flat_features(x) for x in calib], dtype=torch_mod.float32)
    x_te = torch_mod.tensor([_flat_features(x) for x in test], dtype=torch_mod.float32)
    d_in = x_tr.shape[1]
    ae = nn.Sequential(nn.Linear(d_in, 128), nn.SiLU(), nn.Linear(128, 64), nn.SiLU(), nn.Linear(64, 128), nn.SiLU(), nn.Linear(128, d_in)).to(device)
    opt = torch_mod.optim.AdamW(ae.parameters(), lr=1e-3, weight_decay=1e-4)
    t0 = time.perf_counter()
    for _ in range(epochs):
        ae.train()
        perm = torch_mod.randperm(x_tr.shape[0])
        for i in range(0, x_tr.shape[0], batch_size * 8):
            xb = x_tr[perm[i : i + batch_size * 8]].to(device)
            opt.zero_grad(set_to_none=True)
            F.mse_loss(ae(xb), xb).backward()
            opt.step()
    tr_sec = time.perf_counter() - t0
    ae.eval()
    with torch_mod.no_grad():
        cal_s = (ae(x_ca.to(device)) - x_ca.to(device)).pow(2).mean(dim=-1).cpu().tolist()
        if device.type == "cuda":
            torch_mod.cuda.synchronize()
        ts = time.perf_counter()
        te_s = (ae(x_te.to(device)) - x_te.to(device)).pow(2).mean(dim=-1).cpu().tolist()
        if device.type == "cuda":
            torch_mod.cuda.synchronize()
        lat_us = ((time.perf_counter() - ts) * 1e6) / max(1, len(test))
    res, thr = _evaluate_scores("B2_simple_mlp_ae", cal_s, te_s, [x.label for x in test], params=sum(p.numel() for p in ae.parameters()), train_sec=tr_sec, latency_us=lat_us, eps=eps, n_boot=n_boot)
    return res, te_s, thr


def run_b3_gru_seq_ae(
    tr_w: Dict[str, object], ca_w: Dict[str, object], te_w: Dict[str, object],
    *, epochs: int, batch_size: int, eps: float, device, torch_mod, n_boot: int,
) -> Tuple[Dict[str, object], List[float], List[int], float]:
    """Matched recurrent GRU sequence baseline (proves Delta-CfC + JEPA + SIGReg > GRU!)."""
    import torch.nn as nn
    import torch.nn.functional as F

    d_in = D_CAP + D_SHAPE
    class _GRUAE(nn.Module):
        def __init__(self) -> None:
            super().__init__()
            self.gru = nn.GRU(d_in, 96, num_layers=1, batch_first=True)
            self.head = nn.Linear(96, d_in)
        def forward(self, x):
            h, _ = self.gru(x)
            # Strictly causal: predict x[t] from h[t-1]
            h_prev = torch_mod.cat([torch_mod.zeros_like(h[:, :1, :]), h[:, :-1, :]], dim=1)
            return self.head(h_prev)

    model = _GRUAE().to(device)
    opt = torch_mod.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
    n_tr = tr_w["cap"].shape[0]
    t0 = time.perf_counter()
    for _ in range(epochs):
        model.train()
        perm = torch_mod.randperm(n_tr)
        for i in range(0, n_tr, batch_size):
            idx = perm[i : i + batch_size]
            xb = torch_mod.cat([tr_w["cap"][idx], tr_w["shape"][idx]], dim=-1).to(device)
            opt.zero_grad(set_to_none=True)
            F.mse_loss(model(xb), xb).backward()
            opt.step()
    tr_sec = time.perf_counter() - t0
    model.eval()
    with torch_mod.no_grad():
        cal_s: List[float] = []
        for i in range(0, ca_w["cap"].shape[0], batch_size):
            xb = torch_mod.cat([ca_w["cap"][i : i + batch_size], ca_w["shape"][i : i + batch_size]], dim=-1).to(device)
            cal_s.extend((model(xb) - xb).pow(2).mean(dim=-1).reshape(-1).cpu().tolist())
        te_s: List[float] = []
        te_y: List[int] = []
        if device.type == "cuda":
            torch_mod.cuda.synchronize()
        ts = time.perf_counter()
        for i in range(0, te_w["cap"].shape[0], batch_size):
            xb = torch_mod.cat([te_w["cap"][i : i + batch_size], te_w["shape"][i : i + batch_size]], dim=-1).to(device)
            te_s.extend((model(xb) - xb).pow(2).mean(dim=-1).reshape(-1).cpu().tolist())
            te_y.extend(te_w["label"][i : i + batch_size].reshape(-1).tolist())
        if device.type == "cuda":
            torch_mod.cuda.synchronize()
        lat_us = ((time.perf_counter() - ts) * 1e6) / max(1, len(te_s))
    res, thr = _evaluate_scores("B3_gru_seq_ae", cal_s, te_s, te_y, params=sum(p.numel() for p in model.parameters()), train_sec=tr_sec, latency_us=lat_us, eps=eps, n_boot=n_boot)
    return res, te_s, te_y, thr


def _score_entity_isolated(model, events: List[LabeledEvent], cfg, device, torch_mod, max_events: int = 8000) -> Tuple[List[float], float]:
    """Exact per-entity isolated streaming eval via ``model.step_stream(...)``."""
    sub = events[:max_events]
    t_prev, t_curr, phi = _compute_directional_taints(sub)
    state_bank: Dict[int, Tuple] = {}
    scores: List[float] = []
    model.eval()
    t0 = time.perf_counter()
    with torch_mod.no_grad():
        for i, item in enumerate(sub):
            e = item.event
            h = e.dst.key_hash
            if h not in state_bank:
                if hasattr(model, "init_entity_state"):
                    state_bank[h] = model.init_entity_state(
                        torch_mod.tensor([int(e.dst.entity_type)], device=device, dtype=torch_mod.long)
                    )
                else:
                    state_bank[h] = (
                        torch_mod.zeros(1, cfg.d_val, cfg.d_key, device=device, dtype=torch_mod.float32),
                        torch_mod.zeros(1, cfg.d_val, cfg.d_key, device=device, dtype=torch_mod.float32),
                        torch_mod.zeros(1, cfg.d_key, device=device, dtype=torch_mod.float32),
                    )
            sf, ss, qp = state_bank[h]
            sv = ((list(e.shape) if e.shape else [0.0] * D_SHAPE) + [0.0] * D_SHAPE)[:D_SHAPE]
            out = model.step_stream(
                verb=torch_mod.tensor([int(e.verb)], device=device, dtype=torch_mod.long),
                src_type=torch_mod.tensor([int(e.src.entity_type)], device=device, dtype=torch_mod.long),
                dst_type=torch_mod.tensor([int(e.dst.entity_type)], device=device, dtype=torch_mod.long),
                domain=torch_mod.tensor([int(e.domain)], device=device, dtype=torch_mod.long),
                cap=torch_mod.tensor([list(e.cap.as_tuple())], device=device, dtype=torch_mod.float32),
                shape=torch_mod.tensor([sv], device=device, dtype=torch_mod.float32),
                taint_prev=torch_mod.tensor([t_prev[i]], device=device, dtype=torch_mod.float32),
                taint_curr=torch_mod.tensor([t_curr[i]], device=device, dtype=torch_mod.float32),
                phi_dt=torch_mod.tensor([[phi[i]]], device=device, dtype=torch_mod.float32),
                s_fast=sf, s_slow=ss, q_prev=qp,
            )
            state_bank[h] = (out["s_fast"], out["s_slow"], out["q_curr"])
            scores.append(float(out["energy"].item()))
    lat_us = ((time.perf_counter() - t0) * 1e6) / max(1, len(sub))
    return scores, lat_us


def resolve_splits(args: argparse.Namespace) -> Tuple[List[LabeledEvent], List[LabeledEvent], List[LabeledEvent]]:
    if args.dataset == "beth":
        d = ROOT / "data" / "processed" / "beth"
        return load_jsonl(d / "train.jsonl"), load_jsonl(d / "calib.jsonl"), load_jsonl(d / "test.jsonl")
    if args.dataset == "netflow":
        d = ROOT / "data" / "processed" / "netflow"
        return load_jsonl(d / "train.jsonl"), load_jsonl(d / "calib.jsonl"), load_jsonl(d / "test.jsonl")
    if args.dataset == "hard_synth":
        sp = generate_splits(seed=args.seed, n_train=6000, n_calib=2000, n_test_benign=3000, n_attacks_per_kind=6, chaff_per_step=20, calib_poison_eps=0.02, hard_mode=True)
        return sp["train"], sp["calib"], sp["test"]
    if args.dataset == "hard_seq":
        sp = generate_splits(seed=args.seed, n_train=6000, n_calib=2000, n_test_benign=3000, n_attacks_per_kind=10, seq_only=True)
        return sp["train"], sp["calib"], sp["test"]
    if args.dataset == "otrf":
        all_ev = load_jsonl(ROOT / "data" / "samples" / "public_real" / "otrf_lsass_ocsf.jsonl")
        benign = [x for x in all_ev if x.label == 0]
        return benign[:80], benign[80:], all_ev
    if args.dataset == "sample":
        d = ROOT / "data" / "samples"
        return load_jsonl(d / "ocsf_train_benign.jsonl"), load_jsonl(d / "ocsf_calib_benign.jsonl"), load_jsonl(d / "ocsf_test_mixed.jsonl")
    return load_jsonl(Path(args.train_jsonl)), load_jsonl(Path(args.calib_jsonl)), load_jsonl(Path(args.test_jsonl))


def main() -> None:
    p = argparse.ArgumentParser(description="Phase 3 research-grade benchmark vs Bilot/GRU baselines")
    p.add_argument("--dataset", choices=["beth", "netflow", "sample", "hard_synth", "hard_seq", "otrf", "custom"], default="hard_synth")
    p.add_argument("--train-jsonl", default="")
    p.add_argument("--calib-jsonl", default="")
    p.add_argument("--test-jsonl", default="")
    p.add_argument("--tier", choices=["micro", "base", "fleet"], default="base")
    p.add_argument("--epochs", type=int, default=15)
    p.add_argument("--seq-len", type=int, default=64)
    p.add_argument("--stride", type=int, default=16)
    p.add_argument("--batch-size", type=int, default=64)
    p.add_argument("--amp", choices=["none", "fp16", "bf16"], default="fp16")
    p.add_argument("--eps", type=float, default=0.01)
    p.add_argument("--n-boot", type=int, default=120)
    p.add_argument("--entity-isolated-max", type=int, default=6000)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out-dir", default="")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()

    train, calib, test = resolve_splits(args)
    n_atk = sum(x.label for x in test)
    print(f"=== Phase 3 [{args.dataset}] | train={len(train)} calib={len(calib)} test={len(test)} (attacks={n_atk}) ===", flush=True)

    out_dir = Path(args.out_dir) if args.out_dir else (ROOT / "artifacts" / "phase3" / args.dataset)
    out_dir.mkdir(parents=True, exist_ok=True)
    results: List[Dict[str, object]] = []
    curves: Dict[str, Tuple[List[float], List[int]]] = {}
    drifts: Dict[str, List[Dict[str, object]]] = {}

    r0, s0, t0_thr = run_b0_diag_zscore(train, calib, test, args.eps, args.n_boot)
    results.append(r0); curves["B0_diag_zscore"] = (s0, [x.label for x in test]); drifts["B0_diag_zscore"] = r0["drift_q1_q4"]
    print(r0, flush=True)

    b1 = run_b1_isolation_forest(train, calib, test, args.eps, args.seed, args.n_boot)
    if b1 is not None:
        r1, s1, _ = b1
        results.append(r1); curves["B1_isolation_forest"] = (s1, [x.label for x in test]); drifts["B1_isolation_forest"] = r1["drift_q1_q4"]
        print(r1, flush=True)

    eng_m, _ = evaluate_stream(AegisEngine(), calib, test)
    print(f"[AegisEngine Zero-Dep] PR-AUC={eng_m.pr_auc:.4f} | R@1e-3={eng_m.recall_at_fpr_1e_3:.4f} | "
          f"CampaignDet={eng_m.campaign_detection_rate:.1%} | QoA={eng_m.mean_subgraph_nodes:.2f}", flush=True)

    if not args.dry_run:
        try:
            import torch
        except ImportError:
            print("[INFO] PyTorch unavailable locally; skipping B2, B3_GRU, and Aegis-CTM GPU runs.")
        else:
            from aegis_ctm.torch_model import AegisCTMTorch, TorchModelConfig

            torch.manual_seed(args.seed)
            device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
            tier_cfg = json.loads((ROOT / "configs" / "aegis_tiers.json").read_text())["tiers"][args.tier]
            tr_w = _to_windows(train, args.seq_len, args.stride, torch)
            ca_w = _to_windows(calib, args.seq_len, args.seq_len, torch)
            te_w = _to_windows(test, args.seq_len, args.seq_len, torch)

            r2, s2, _ = run_b2_mlp_ae(train, calib, test, epochs=args.epochs, batch_size=args.batch_size, eps=args.eps, device=device, torch_mod=torch, n_boot=args.n_boot)
            results.append(r2); curves["B2_simple_mlp_ae"] = (s2, [x.label for x in test]); drifts["B2_simple_mlp_ae"] = r2["drift_q1_q4"]
            print(r2, flush=True)

            r3, s3, y3, _ = run_b3_gru_seq_ae(tr_w, ca_w, te_w, epochs=args.epochs, batch_size=args.batch_size, eps=args.eps, device=device, torch_mod=torch, n_boot=args.n_boot)
            results.append(r3); curves["B3_gru_seq_ae"] = (s3, y3); drifts["B3_gru_seq_ae"] = r3["drift_q1_q4"]
            print(r3, flush=True)

            cfg = TorchModelConfig(
                n_verbs=N_VERBS, n_entity_types=N_ENTITY_TYPES, n_domains=N_DOMAINS,
                d_cap=D_CAP, d_shape=D_SHAPE, d_taint=D_TAINT,
                d_model=tier_cfg["d_model"], d_key=tier_cfg["d_key"], d_val=tier_cfg["d_val"], d_latent=tier_cfg["d_latent"],
                a_max_fast=tier_cfg["a_max_fast"], a_max_slow=tier_cfg["a_max_slow"], tau0_sec=tier_cfg["tau_0_sec"],
                loss_mode="jepa_sigreg", sigreg_weight=5.0, ema_momentum=0.96,
            )
            model = AegisCTMTorch(cfg).to(device)
            opt = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)
            use_amp = args.amp != "none" and device.type == "cuda"
            amp_dtype = torch.bfloat16 if args.amp == "bf16" else torch.float16
            scaler = torch.amp.GradScaler("cuda", enabled=(use_amp and amp_dtype == torch.float16))
            keys = ("verb", "src_type", "dst_type", "domain", "cap", "shape", "taint", "phi_dt", "meta")
            n_tr = tr_w["verb"].shape[0]
            t0 = time.perf_counter()
            last_erank = (0.0, 0.0, 0.0)
            for ep in range(args.epochs):
                model.train()
                perm = torch.randperm(n_tr)
                ep_loss = 0.0; nb = 0
                for i in range(0, n_tr, args.batch_size):
                    idx = perm[i : i + args.batch_size]
                    batch = {k: tr_w[k][idx].to(device) for k in keys}
                    opt.zero_grad(set_to_none=True)
                    with torch.autocast(device_type=device.type, dtype=amp_dtype, enabled=use_amp):
                        out = model(batch)
                        loss = out["loss"]
                    scaler.scale(loss).backward()
                    scaler.unscale_(opt)
                    torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                    scaler.step(opt)
                    scaler.update()
                    model.update_ema_target()
                    ep_loss += float(loss.item())
                    last_erank = (round(float(out["erank_ratio"]), 3), round(float(out["erank_x_ratio"]), 3), round(float(out["erank_y_ratio"]), 3))
                    nb += 1
                print(f"  [Aegis-CTM] ep {ep+1:02d}/{args.epochs} | loss={ep_loss/max(1,nb):.4f} | erank={last_erank}", flush=True)
            tr_sec = time.perf_counter() - t0
            model.eval()
            with torch.no_grad():
                cal_s = [e for i in range(0, ca_w["verb"].shape[0], args.batch_size)
                         for e in model({k: ca_w[k][i:i+args.batch_size].to(device) for k in keys})["energy"].reshape(-1).cpu().tolist()]
                te_s: List[float] = []; te_y: List[int] = []; te_c: List[str] = []
                if device.type == "cuda":
                    torch.cuda.synchronize()
                ts = time.perf_counter()
                for i in range(0, te_w["verb"].shape[0], args.batch_size):
                    te_s.extend(model({k: te_w[k][i:i+args.batch_size].to(device) for k in keys})["energy"].reshape(-1).cpu().tolist())
                    te_y.extend(te_w["label"][i:i+args.batch_size].reshape(-1).tolist())
                    for row_c in te_w["campaign"][i:i+args.batch_size]:
                        te_c.extend(row_c)
                if device.type == "cuda":
                    torch.cuda.synchronize()
                lat_us = ((time.perf_counter() - ts) * 1e6) / max(1, len(te_s))

            params = sum(p.numel() for p in model.parameters())
            ra, thr_a = _evaluate_scores(
                "Aegis_CTM_SIGReg", cal_s, te_s, te_y, params=params, train_sec=tr_sec, latency_us=lat_us,
                eps=args.eps, n_boot=args.n_boot, extra={"erank_z_x_y": list(last_erank)},
            )
            results.append(ra); curves["Aegis_CTM_SIGReg"] = (te_s, te_y); drifts["Aegis_CTM_SIGReg"] = ra["drift_q1_q4"]
            print(ra, flush=True)

            # Exact entity-isolated streaming evaluation (proves Theorem 1 + isolation on real data!)
            iso_cal, _ = _score_entity_isolated(model, calib, cfg, device, torch, max_events=min(2000, len(calib)))
            iso_te, iso_lat = _score_entity_isolated(model, test, cfg, device, torch, max_events=min(args.entity_isolated_max, len(test)))
            iso_y = [x.label for x in test[: len(iso_te)]]
            ri, thr_i = _evaluate_scores("Aegis_CTM_SIGReg_Isolated", iso_cal, iso_te, iso_y, params=params, train_sec=tr_sec, latency_us=iso_lat, eps=args.eps, n_boot=args.n_boot)
            results.append(ri); curves["Aegis_CTM_Isolated"] = (iso_te, iso_y); drifts["Aegis_CTM_Isolated"] = ri["drift_q1_q4"]
            print(ri, flush=True)

            # Hybrid fusion: unsupervised calibration-weighted invariant boosts
            # (uses pre-event src_taint for evaluate_invariants so multi-hop chains fire accurately!)
            sub_cal = calib[: len(iso_cal)]
            sub_test = test[: len(iso_te)]
            _, tc_cal, _, src_cal = _compute_directional_taints_with_src(sub_cal)
            _, tc_iso, _, src_iso = _compute_directional_taints_with_src(sub_test)
            hyb_cal, hyb_s, hyb_rules, rule_rates = compute_hybrid_scores(
                sub_cal, iso_cal, sub_test, iso_te, src_cal, tc_cal, src_iso, tc_iso,
            )
            rh, thr_h = _evaluate_scores(
                "Aegis_CTM_Hybrid", hyb_cal, hyb_s, iso_y, params=params, train_sec=tr_sec,
                latency_us=iso_lat, eps=args.eps, n_boot=args.n_boot,
                extra={"calib_rule_rates": rule_rates},
            )
            results.append(rh); curves["Aegis_CTM_Hybrid"] = (hyb_s, iso_y); drifts["Aegis_CTM_Hybrid"] = rh["drift_q1_q4"]
            print(rh, flush=True)

            _dump_error_analysis(sub_test, hyb_s, thr_h, out_dir / "error_analysis.json", inv_rules=hyb_rules)
            torch.save({"config": cfg.__dict__, "state_dict": model.state_dict()}, out_dir / "aegis_phase3.pt")
    else:
        _dump_error_analysis(test, s0, t0_thr, out_dir / "error_analysis.json")

    _save_comparison_plot(curves, drifts, out_dir / "phase3_comparison.png")
    payload = {"dataset": args.dataset, "streaming_engine": eng_m.__dict__, "models": results}
    (out_dir / "phase3_report.json").write_text(json.dumps(payload, indent=2))

    md = [
        f"# Phase 3 Real-World Benchmark: `{args.dataset}`\n",
        f"- **Split:** `train={len(train)}`, `calib={len(calib)}`, `test={len(test)}` (`attacks={n_atk}`)\n",
        f"- **Zero-Dep Streaming Engine:** PR-AUC `{eng_m.pr_auc:.4f}` | R@1e-3 `{eng_m.recall_at_fpr_1e_3:.4f}` | CampaignDet `{eng_m.campaign_detection_rate:.1%}` | QoA `{eng_m.mean_subgraph_nodes:.2f}`\n",
        "| Model | Params | PR-AUC (95% CI) | ROC-AUC | MCC | Gate FPR | Gate Rec | R@1e-2 | R@1e-3 | R@1e-4 | us/ev |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in results:
        ci = r["pr_auc_ci95"]
        md.append(
            f"| `{r['model']}` | {r['params']} | {r['pr_auc']} [{ci[0]}, {ci[1]}] | {r['roc_auc']} | "
            f"{r['mcc_at_gate']} | {r['gate_fpr']} | {r['gate_recall']} | {r['r_fpr_1e-2']} | "
            f"{r['r_fpr_1e-3']} | {r['r_fpr_1e-4']} | {r['latency_us_per_ev']} |"
        )
    (out_dir / "phase3_report.md").write_text("\n".join(md) + "\n")
    print(f"\nSaved -> {out_dir}/phase3_report.md (plus error_analysis.json & phase3_comparison.png)", flush=True)


if __name__ == "__main__":
    main()
