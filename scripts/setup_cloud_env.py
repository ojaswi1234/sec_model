#!/usr/bin/env python3
"""Automatic Kaggle / Google Colab environment configurator & dataset integrator.

Handles:
  1. Runtime detection (Kaggle / Google Colab / Local)
  2. Hardware profiling (CPU, RAM, GPU, VRAM, bf16/fp16 support)
  3. Safe dependency setup (never overwrites preinstalled CUDA PyTorch!)
  4. Automatic dataset discovery & OCSF conversion across:
       - /kaggle/input/** (attached Kaggle datasets)
       - /content/drive/MyDrive/** (optional mounted Google Drive)
       - data/raw/** (local cache)
       - Compact real OTRF downloads + curated sample regeneration
  5. Writes artifacts/env_profile.json with auto-tuned training CLI flags
     so Colab/Kaggle notebooks run end-to-end with zero manual tweaking.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis_ctm.converters import (
    convert_beth_csv,
    convert_netflow_csv,
    convert_otrf_zip,
    save_jsonl,
)


def detect_runtime() -> str:
    if os.environ.get("KAGGLE_KERNEL_RUN_TYPE") or Path("/kaggle/working").exists():
        return "kaggle"
    if os.environ.get("COLAB_RELEASE_TAG"):
        return "colab"
    try:
        if importlib.util.find_spec("google.colab") is not None:
            return "colab"
    except ModuleNotFoundError:
        pass
    return "local"


def get_system_ram_gb() -> float:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    kb = float(line.split()[1])
                    return round(kb / (1024.0 * 1024.0), 2)
    except OSError:
        pass
    return 0.0


def probe_hardware() -> Dict[str, object]:
    info: Dict[str, object] = {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_cores": os.cpu_count() or 1,
        "ram_gb": get_system_ram_gb(),
        "disk_free_gb": round(shutil.disk_usage(ROOT).free / (1024.0 ** 3), 2),
        "cuda_available": False,
        "gpu_name": None,
        "gpu_vram_gb": 0.0,
        "bf16_supported": False,
    }
    try:
        import torch

        info["torch_version"] = torch.__version__
        if torch.cuda.is_available():
            props = torch.cuda.get_device_properties(0)
            info["cuda_available"] = True
            info["gpu_name"] = props.name
            info["gpu_vram_gb"] = round(props.total_memory / (1024.0 ** 3), 2)
            # Only use bf16 on Ampere+ (SM >= 8.0); Turing T4 emulates bf16 poorly in PyTorch!
            major, _ = torch.cuda.get_device_capability(0)
            info["bf16_supported"] = bool(major >= 8 and torch.cuda.is_bf16_supported())
    except ImportError:
        info["torch_version"] = None
    return info


def recommend_training_config(hw: Dict[str, object]) -> Dict[str, object]:
    """Select optimal tier, batch size, seq length, and AMP precision for detected hardware."""
    vram = float(hw.get("gpu_vram_gb") or 0.0)
    bf16 = bool(hw.get("bf16_supported"))
    if hw.get("cuda_available"):
        if vram >= 30.0:
            return {"tier": "fleet", "batch_size": 128, "seq_len": 96, "amp": "bf16" if bf16 else "fp16", "epochs": 30}
        if vram >= 12.0:
            return {"tier": "base", "batch_size": 64, "seq_len": 64, "amp": "bf16" if bf16 else "fp16", "epochs": 25}
        return {"tier": "micro", "batch_size": 32, "seq_len": 48, "amp": "fp16", "epochs": 20}
    return {"tier": "micro", "batch_size": 16, "seq_len": 32, "amp": "none", "epochs": 8}


def ensure_packages(install_deps: bool) -> List[str]:
    """Install lightweight utility packages WITHOUT overwriting CUDA torch."""
    needed = []
    for pkg, mod in (("pytest", "pytest"), ("matplotlib", "matplotlib")):
        if importlib.util.find_spec(mod) is None:
            needed.append(pkg)
    if not install_deps or not needed:
        return needed

    uv_bin = shutil.which("uv")
    if uv_bin:
        cmd = [uv_bin, "pip", "install", "--system", "-q", *needed]
    else:
        cmd = [sys.executable, "-m", "pip", "install", "-q", *needed]
    print(f"[SETUP] Installing missing packages: {needed}")
    subprocess.run(cmd, check=False)
    return needed


def _has_kaggle_creds() -> bool:
    if os.environ.get("KAGGLE_USERNAME") and os.environ.get("KAGGLE_KEY"):
        return True
    return (Path.home() / ".kaggle" / "kaggle.json").exists()


def _chronological_split(items: list, train_frac: float = 0.60, calib_frac: float = 0.15) -> Tuple[list, list, list]:
    items_sorted = sorted(items, key=lambda x: x.event.timestamp)
    n = len(items_sorted)
    i1 = int(n * train_frac)
    i2 = int(n * (train_frac + calib_frac))
    # Train & calib keep benign-only where possible to preserve unsupervised JEPA protocol
    train = [x for x in items_sorted[:i1] if x.label == 0] or items_sorted[:i1]
    calib = [x for x in items_sorted[i1:i2] if x.label == 0] or items_sorted[i1:i2]
    test = items_sorted[i2:]
    return train, calib, test


def discover_and_integrate_datasets(
    *,
    runtime: str,
    max_events_per_source: int = 100000,
    fetch_small_otrf: bool = False,
    fetch_kaggle: bool = False,
    extra_roots: Optional[List[str]] = None,
    out_processed_dir: Optional[Path] = None,
) -> Dict[str, object]:
    """Scan Kaggle/Colab/local paths and convert discovered datasets to OCSF JSONL."""
    search_roots: List[Path] = [ROOT / "data" / "raw"]
    if runtime == "kaggle":
        search_roots.append(Path("/kaggle/input"))
    elif runtime == "colab":
        search_roots.append(Path("/content/drive/MyDrive"))
        search_roots.append(Path("/content/data"))
    for p in extra_roots or []:
        search_roots.append(Path(p))

    out_proc = out_processed_dir if out_processed_dir is not None else (ROOT / "data" / "processed")
    out_proc.mkdir(parents=True, exist_ok=True)
    integrated: Dict[str, Dict[str, object]] = {}

    # Ensure sample datasets exist (regenerate if git repo omitted .jsonl files)
    sdir = ROOT / "data" / "samples"
    if not (sdir / "ocsf_train_benign.jsonl").exists():
        print("[DATA] Generating sample OCSF splits via build_sample_datasets.py ...")
        subprocess.run([sys.executable, str(ROOT / "scripts" / "build_sample_datasets.py")], check=True)
    integrated["sample_jsonl"] = {
        "train": str(sdir / "ocsf_train_benign.jsonl"),
        "calib": str(sdir / "ocsf_calib_benign.jsonl"),
        "test": str(sdir / "ocsf_test_mixed.jsonl"),
    }

    # Optional small real OTRF download
    if fetch_small_otrf:
        print("[DATA] Fetching compact real OTRF Windows Sysmon samples ...")
        subprocess.run([sys.executable, str(ROOT / "scripts" / "download_datasets.py"), "--dataset", "all_small"], check=False)

    # Optional Kaggle CLI fetch
    if fetch_kaggle and _has_kaggle_creds() and shutil.which("kaggle"):
        for slug, dest_name in (
            ("katehighnam/beth-dataset", "beth"),
            ("dhoogla/nfunswnb15v2", "nf_unsw_nb15"),
        ):
            dest = ROOT / "data" / "raw" / dest_name
            if not dest.exists():
                dest.mkdir(parents=True, exist_ok=True)
                print(f"[KAGGLE] Downloading {slug} -> {dest}")
                subprocess.run(["kaggle", "datasets", "download", "-d", slug, "-p", str(dest), "--unzip"], check=False)

    # Scan discovered roots
    beth_train = beth_val = beth_test = None
    netflow_csvs: List[Path] = []
    otrf_zips: List[Path] = []

    for root in search_roots:
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if not p.is_file():
                continue
            low = p.name.lower()
            if "labelled_training" in low and low.endswith(".csv"):
                beth_train = p
            elif "labelled_validation" in low and low.endswith(".csv"):
                beth_val = p
            elif "labelled_testing" in low and low.endswith(".csv"):
                beth_test = p
            elif ("nf-unsw" in low or "nf-cse" in low or "unsw-nb15" in low) and low.endswith(".csv"):
                netflow_csvs.append(p)
            elif ("lsass" in low or "mimikatz" in low or "mordor" in low or "otrf" in low) and low.endswith(".zip"):
                otrf_zips.append(p)

    # Convert BETH if found
    if beth_train and beth_val and beth_test:
        bdir = out_proc / "beth"
        tr = convert_beth_csv(beth_train, max_events=max_events_per_source)
        ca = convert_beth_csv(beth_val, max_events=max_events_per_source // 2)
        te = convert_beth_csv(beth_test, max_events=max_events_per_source)
        save_jsonl(bdir / "train.jsonl", tr)
        save_jsonl(bdir / "calib.jsonl", ca)
        save_jsonl(bdir / "test.jsonl", te)
        integrated["beth"] = {
            "train": str(bdir / "train.jsonl"),
            "calib": str(bdir / "calib.jsonl"),
            "test": str(bdir / "test.jsonl"),
            "counts": {"train": len(tr), "calib": len(ca), "test": len(te)},
        }
        print(f"[INTEGRATED] BETH -> {bdir} (train={len(tr)}, calib={len(ca)}, test={len(te)})")

    # Convert first discovered NetFlow CSV with strict chronological split
    if netflow_csvs:
        nf_path = sorted(netflow_csvs)[0]
        nf_dir = out_proc / "netflow"
        ev_all = convert_netflow_csv(nf_path, max_events=max_events_per_source)
        tr, ca, te = _chronological_split(ev_all)
        save_jsonl(nf_dir / "train.jsonl", tr)
        save_jsonl(nf_dir / "calib.jsonl", ca)
        save_jsonl(nf_dir / "test.jsonl", te)
        integrated["netflow"] = {
            "source": str(nf_path),
            "train": str(nf_dir / "train.jsonl"),
            "calib": str(nf_dir / "calib.jsonl"),
            "test": str(nf_dir / "test.jsonl"),
            "counts": {"train": len(tr), "calib": len(ca), "test": len(te)},
        }
        print(f"[INTEGRATED] NetFlow ({nf_path.name}) -> {nf_dir} (train={len(tr)}, calib={len(ca)}, test={len(te)})")

    # Convert OTRF zips (for Purple-team real replay)
    if otrf_zips:
        otrf_out = out_proc / "otrf"
        converted_otrf = []
        for zp in sorted(otrf_zips)[:4]:
            try:
                ev = convert_otrf_zip(zp, max_events=20000)
                dest = otrf_out / f"{zp.stem}_ocsf.jsonl"
                save_jsonl(dest, ev)
                converted_otrf.append({"source": str(zp), "out": str(dest), "events": len(ev)})
            except Exception as exc:  # pragma: no cover - defensive for malformed external zips
                print(f"[WARN] Skipped {zp}: {exc}")
        if converted_otrf:
            integrated["otrf_replay"] = {"files": converted_otrf}

    return {"search_roots": [str(r) for r in search_roots], "integrated": integrated}


def build_recommended_command(rec: Dict[str, object], ds_info: Dict[str, object]) -> str:
    integrated = ds_info["integrated"]  # type: ignore[index]
    if "beth" in integrated:
        paths = integrated["beth"]
        data_args = (
            f"--data-source custom_jsonl "
            f"--train-jsonl {paths['train']} --calib-jsonl {paths['calib']} --test-jsonl {paths['test']}"
        )
    elif "netflow" in integrated:
        paths = integrated["netflow"]
        data_args = (
            f"--data-source custom_jsonl "
            f"--train-jsonl {paths['train']} --calib-jsonl {paths['calib']} --test-jsonl {paths['test']}"
        )
    else:
        data_args = "--data-source sample_jsonl"

    return (
        f"python scripts/train_aegis_ctm.py {data_args} "
        f"--tier {rec['tier']} --loss-mode jepa_sigreg "
        f"--epochs {rec['epochs']} --seq-len {rec['seq_len']} "
        f"--batch-size {rec['batch_size']} --amp {rec['amp']} "
        f"--out-dir artifacts/auto_run"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Auto-configure Kaggle/Colab env & integrate datasets")
    parser.add_argument("--install-deps", action="store_true", help="Install missing pytest/matplotlib without touching CUDA torch")
    parser.add_argument("--fetch-small-otrf", action="store_true", help="Download compact real OTRF Windows Sysmon samples")
    parser.add_argument("--fetch-kaggle", action="store_true", help="Auto-download BETH/NF-UNSW-NB15 if Kaggle credentials exist")
    parser.add_argument("--max-events", type=int, default=100000)
    parser.add_argument("--extra-data-root", action="append", default=[], help="Extra directory to scan for datasets")
    parser.add_argument("--out-profile", type=str, default="artifacts/env_profile.json")
    args = parser.parse_args()

    runtime = detect_runtime()
    print(f"=== Aegis-CTM Auto-Setup (runtime={runtime}) ===")
    ensure_packages(args.install_deps)
    hw = probe_hardware()
    rec = recommend_training_config(hw)
    ds = discover_and_integrate_datasets(
        runtime=runtime,
        max_events_per_source=args.max_events,
        fetch_small_otrf=args.fetch_small_otrf,
        fetch_kaggle=args.fetch_kaggle,
        extra_roots=args.extra_data_root,
    )
    cmd = build_recommended_command(rec, ds)

    profile = {
        "runtime": runtime,
        "hardware": hw,
        "recommended": rec,
        "datasets": ds,
        "recommended_command": cmd,
    }
    out_path = ROOT / args.out_profile
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(profile, indent=2))

    print(f"[HW]  CPU={hw['cpu_cores']} | RAM={hw['ram_gb']}GB | DiskFree={hw['disk_free_gb']}GB | "
          f"CUDA={hw['cuda_available']} | GPU={hw['gpu_name']} ({hw['gpu_vram_gb']}GB) | bf16={hw['bf16_supported']}")
    print(f"[REC] tier={rec['tier']} | batch={rec['batch_size']} | seq={rec['seq_len']} | amp={rec['amp']} | epochs={rec['epochs']}")
    print(f"[DATA] Integrated sources: {list(ds['integrated'].keys())}")
    print(f"[SAVED] Profile -> {out_path}")
    print(f"\n[NEXT COMMAND]\n  {cmd}\n")


if __name__ == "__main__":
    main()
