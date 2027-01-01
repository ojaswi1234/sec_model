"""Tests for Kaggle/Colab auto-setup & dataset discovery script."""

from __future__ import annotations

import csv
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_setup_module():
    spec = importlib.util.spec_from_file_location("setup_cloud_env", ROOT / "scripts" / "setup_cloud_env.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_hardware_recommendation_tiers() -> None:
    mod = _load_setup_module()
    assert mod.recommend_training_config({"cuda_available": False, "gpu_vram_gb": 0})["tier"] == "micro"
    rec_t4 = mod.recommend_training_config({"cuda_available": True, "gpu_vram_gb": 15.0, "bf16_supported": False})
    assert rec_t4["tier"] == "base" and rec_t4["amp"] == "fp16"
    rec_a100 = mod.recommend_training_config({"cuda_available": True, "gpu_vram_gb": 40.0, "bf16_supported": True})
    assert rec_a100["tier"] == "fleet" and rec_a100["amp"] == "bf16"


def test_dataset_discovery_finds_netflow_and_builds_cmd(tmp_path: Path) -> None:
    mod = _load_setup_module()
    nf = tmp_path / "nf-unsw-nb15-sample.csv"
    with nf.open("w", newline="") as fh:
        w = csv.DictWriter(
            fh,
            fieldnames=["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_DST_PORT", "IN_BYTES", "OUT_BYTES", "FLOW_DURATION_MILLISECONDS", "Label", "Attack"],
        )
        w.writeheader()
        for i in range(25):
            w.writerow({
                "IPV4_SRC_ADDR": "10.0.0.2",
                "IPV4_DST_ADDR": "1.1.1.1",
                "L4_DST_PORT": "443",
                "IN_BYTES": "500",
                "OUT_BYTES": "200",
                "FLOW_DURATION_MILLISECONDS": "100",
                "Label": "1" if i >= 22 else "0",
                "Attack": "Recon" if i >= 22 else "Benign",
            })

    ds = mod.discover_and_integrate_datasets(
        runtime="local",
        extra_roots=[str(tmp_path)],
        max_events_per_source=100,
        out_processed_dir=tmp_path / "processed",
    )
    assert "sample_jsonl" in ds["integrated"]
    assert "netflow" in ds["integrated"]
    cmd = mod.build_recommended_command(
        {"tier": "base", "epochs": 10, "seq_len": 64, "batch_size": 64, "amp": "fp16"},
        ds,
    )
    assert "--data-source custom_jsonl" in cmd
    assert "netflow/train.jsonl" in cmd
