"""Comprehensive tests for Phase 3 converters, baselines, drift slices, and bootstrap CIs."""

from __future__ import annotations

import csv
import importlib.util
from pathlib import Path

from aegis_ctm.converters import (
    convert_beth_csv,
    convert_darpa_tc_edge,
    convert_netflow_csv,
    convert_zeek_conn_record,
)
from aegis_ctm.schema import D_SHAPE, Verb

ROOT = Path(__file__).resolve().parents[1]


def _load_phase3():
    spec = importlib.util.spec_from_file_location("train_phase3_real", ROOT / "scripts" / "train_phase3_real.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_enriched_beth_and_netflow_and_zeek_and_darpa_converters(tmp_path: Path) -> None:
    beth = tmp_path / "beth.csv"
    with beth.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["timestamp", "hostName", "parentProcessId", "processId", "userId", "eventName", "args", "argsNum", "returnValue", "mountNamespace", "processName", "sus", "evil"])
        w.writeheader()
        w.writerow({"timestamp": "1.0", "hostName": "h1", "parentProcessId": "1", "processId": "2", "userId": "0", "eventName": "unshare", "args": "/etc/shadow", "argsNum": "3", "returnValue": "-1", "mountNamespace": "4026532222", "processName": "sh", "sus": "1", "evil": "1"})
    bev = convert_beth_csv(beth)[0]
    assert bev.event.cap.touches_cred == 1.0
    assert bev.event.cap.is_lateral == 1.0
    assert bev.event.shape[16] == 1.0  # negative returnValue error flag
    assert bev.event.shape[18] == 1.0  # non-default mount namespace

    nf = tmp_path / "nf.csv"
    with nf.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT", "PROTOCOL", "TCP_FLAGS", "IN_BYTES", "OUT_BYTES", "IN_PKTS", "OUT_PKTS", "FLOW_DURATION_MILLISECONDS", "Label", "Attack"])
        w.writeheader()
        w.writerow({"IPV4_SRC_ADDR": "10.0.0.5", "IPV4_DST_ADDR": "172.20.0.9", "L4_SRC_PORT": "54321", "L4_DST_PORT": "445", "PROTOCOL": "6", "TCP_FLAGS": "2", "IN_BYTES": "60", "OUT_BYTES": "600", "IN_PKTS": "1", "OUT_PKTS": "10", "FLOW_DURATION_MILLISECONDS": "50", "Label": "1", "Attack": "SMB_Scan"})
    nev = convert_netflow_csv(nf)[0]
    assert nev.event.cap.is_lateral == 1.0  # 172.20.x.x is properly RFC1918 private!
    assert nev.event.shape[16] == 1.0  # SYN-only scan flag
    assert len(nev.event.shape) == D_SHAPE

    zk = convert_zeek_conn_record({"id.orig_h": "10.0.0.1", "id.resp_h": "8.8.8.8", "id.resp_p": 53, "orig_bytes": 120, "resp_bytes": 40, "orig_pkts": 2, "resp_pkts": 1, "duration": 0.1, "proto": "udp", "ts": 100.0, "label": 1})
    assert zk.event.verb == Verb.DNS_QUERY and zk.event.cap.is_egress == 1.0

    dt = convert_darpa_tc_edge({"src_uuid": "p1", "dst_uuid": "f1", "event_type": "EVENT_MPROTECT", "object_path": "/etc/shadow", "timestamp_ns": 1700000000000000000, "label": 1})
    assert dt.event.verb == Verb.INJECT and dt.event.cap.touches_cred == 1.0


def test_b0_drift_bootstrap_and_gru_presence() -> None:
    mod = _load_phase3()
    scores = [0.1] * 80 + [0.9] * 20
    labels = [0] * 80 + [1] * 20
    ci = mod.bootstrap_ci(scores, labels, mod._pr_auc, n_boot=40)
    assert ci[0] <= ci[1] and ci[0] > 0.8
    qs = mod.quarter_drift_slices(scores, labels, thr=0.5)
    assert len(qs) == 4 and qs[0]["quarter"] == "Q1" and qs[3]["quarter"] == "Q4"

    src = (ROOT / "scripts" / "train_phase3_real.py").read_text()
    assert "B3_gru_seq_ae" in src
    assert "Aegis_CTM_SIGReg_Isolated" in src
    assert "Aegis_CTM_Hybrid" in src
    assert "error_analysis.json" in src
    assert "phase3_comparison.png" in src


def test_torch_model_has_vectorized_sequence_path() -> None:
    src = (ROOT / "aegis_ctm" / "torch_model.py").read_text()
    assert "def forward_sequence(" in src
    assert "self.cell.forward_sequence(" in src


def test_hybrid_fusion_anti_poison_and_damps_benign_rules() -> None:
    from aegis_ctm.synthetic import generate_splits

    mod = _load_phase3()
    sp = generate_splits(
        seed=42, n_train=600, n_calib=400, n_test_benign=400,
        n_attacks_per_kind=2, chaff_per_step=10, calib_poison_eps=0.02, hard_mode=True,
    )
    cal = sp["calib"]
    te = sp["test"]
    tp_c, tc_c, _ = mod._compute_directional_taints(cal)
    tp_t, tc_t, _ = mod._compute_directional_taints(te)

    # Flat benign neural energy (0.14) vs borderline elevated attack energy (0.335)
    cal_n = [0.14] * len(cal)
    te_n = [0.335 if x.label == 1 else 0.14 for x in te]
    hyb_c, hyb_t, rules_t, rates = mod.compute_hybrid_scores(cal, cal_n, te, te_n, tp_c, tc_c, tp_t, tc_t)

    # Any noisy contextual rule seen in calib must NOT push a 0.14 benign admin above 0.335 attack
    for i, it in enumerate(te):
        if it.label == 0 and it.campaign == "benign_admin" and rules_t[i]:
            assert hyb_t[i] < 0.22, f"benign_admin leaked above floor: {hyb_t[i]} rules={rules_t[i]}"
        if it.campaign in ("audit_tamper", "honeytoken") and rules_t[i]:
            # Hard invariants keep full +0.35 floor even if seen in poisoned calib
            assert hyb_t[i] >= te_n[i] + 0.349

    # Poisoning test: confirm INV-001/INV-002 are still +0.35 when audit_tamper appears in calib
    audit_ev = next(x for x in te if x.campaign == "audit_tamper")
    tp_a, tc_a, _ = mod._compute_directional_taints([audit_ev])
    _, hyb_poison, rules_p, rates_p = mod.compute_hybrid_scores(
        [audit_ev] * 5, [0.10] * 5, [audit_ev], [0.10],
        tp_a * 5, tc_a * 5, tp_a, tc_a,
    )
    assert "INV-001" in rules_p[0]
    assert rates_p["INV-001"] == 1.0
    assert abs((hyb_poison[0] - 0.10) - 0.35) < 1e-6
