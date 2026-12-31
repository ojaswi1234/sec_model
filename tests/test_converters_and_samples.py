"""Tests for telemetry converters, shape extractor, and curated + real sample datasets."""

from __future__ import annotations

import csv
from pathlib import Path

from aegis_ctm.converters import (
    convert_beth_csv,
    convert_netflow_csv,
    extract_shape_features,
    load_jsonl,
    save_jsonl,
)
from aegis_ctm.engine import AegisEngine
from aegis_ctm.schema import (
    CanonicalEvent,
    CapabilityCoords,
    Domain,
    EntityRef,
    EntityType,
    Verb,
)
from aegis_ctm.synthetic import LabeledEvent

ROOT = Path(__file__).resolve().parents[1]


def test_shape_features_bounded_and_capped() -> None:
    short = extract_shape_features("ls -la /tmp")
    huge = extract_shape_features("A" * 50000 + "|;base64==" + "B" * 50000)
    assert len(short) == 16 and len(huge) == 16
    assert all(0.0 <= x <= 1.0 for x in short)
    assert all(0.0 <= x <= 1.0 for x in huge)


def test_jsonl_roundtrip(tmp_path: Path) -> None:
    ev = LabeledEvent(
        CanonicalEvent(
            src=EntityRef(11, EntityType.AI_AGENT, role_id=2, criticality=1.2),
            dst=EntityRef(22, EntityType.TOOL_MCP, role_id=3, criticality=1.3),
            verb=Verb.INVOKE_TOOL,
            cap=CapabilityCoords(is_ai_tool_boundary=1.0, is_ingress=1.0, trust_src=0.1, trust_dst=0.9),
            shape=extract_shape_features("mcp://tool/run"),
            timestamp=100.5,
            ingest_time=100.55,
            domain=Domain.AI_AGENT_MCP,
            observability_confidence=0.95,
            event_id=7,
        ),
        label=1,
        campaign="unit_test",
        is_attack_node=True,
    )
    p = tmp_path / "rt.jsonl"
    assert save_jsonl(p, [ev]) == 1
    loaded = load_jsonl(p)
    assert len(loaded) == 1
    assert loaded[0].event.domain == Domain.AI_AGENT_MCP
    assert loaded[0].event.verb == Verb.INVOKE_TOOL
    assert loaded[0].label == 1 and loaded[0].campaign == "unit_test"


def test_beth_and_netflow_csv_converters(tmp_path: Path) -> None:
    beth = tmp_path / "beth.csv"
    with beth.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["timestamp", "hostName", "parentProcessId", "processId", "userId", "eventName", "args", "sus", "evil"])
        w.writeheader()
        w.writerow({"timestamp": "10.0", "hostName": "h1", "parentProcessId": "1", "processId": "2", "userId": "0", "eventName": "setuid", "args": "/etc/shadow", "sus": "1", "evil": "1"})
    b_ev = convert_beth_csv(beth)
    assert len(b_ev) == 1 and b_ev[0].label == 1 and b_ev[0].event.cap.touches_cred == 1.0

    nf = tmp_path / "nf.csv"
    with nf.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_DST_PORT", "IN_BYTES", "OUT_BYTES", "FLOW_DURATION_MILLISECONDS", "Label", "Attack"])
        w.writeheader()
        w.writerow({"IPV4_SRC_ADDR": "10.0.0.5", "IPV4_DST_ADDR": "8.8.8.8", "L4_DST_PORT": "53", "IN_BYTES": "120", "OUT_BYTES": "8000", "FLOW_DURATION_MILLISECONDS": "500", "Label": "1", "Attack": "dns_exfil"})
    n_ev = convert_netflow_csv(nf)
    assert len(n_ev) == 1 and n_ev[0].label == 1 and n_ev[0].event.verb == Verb.DNS_QUERY


def test_curated_and_real_sample_datasets_load() -> None:
    sdir = ROOT / "data" / "samples"
    train = load_jsonl(sdir / "ocsf_train_benign.jsonl")
    calib = load_jsonl(sdir / "ocsf_calib_benign.jsonl")
    test = load_jsonl(sdir / "ocsf_test_mixed.jsonl")
    stress = load_jsonl(sdir / "ocsf_adversarial_stress.jsonl")
    assert len(train) >= 2000 and len(calib) >= 500
    assert any(x.label == 1 for x in test)
    assert any(x.campaign == "prompt_injection_log" for x in stress)
    assert any(x.campaign == "clock_backdate_tamper" for x in stress)

    otrf = sdir / "public_real" / "otrf_lsass_ocsf.jsonl"
    assert otrf.exists()
    real_events = load_jsonl(otrf)
    assert len(real_events) > 50
    # Verify real Windows Security 1102 audit clear or LSASS event triggers invariant / S4
    eng = AegisEngine()
    assert any(eng.process_event(it.event).hits for it in real_events)
