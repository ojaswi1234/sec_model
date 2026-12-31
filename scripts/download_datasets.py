#!/usr/bin/env python3
"""Public cybersecurity dataset downloader & OCSF converter for Aegis-CTM.

Direct HTTP fetch for compact OTRF Security-Datasets (stored under data/raw/,
converted to data/samples/public_real/). Also prints exact Kaggle / academic
links for large multi-GB benchmarks (BETH, LANL, DARPA TC, NF-UNSW-NB15-v3).
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis_ctm.converters import convert_otrf_zip, save_jsonl

CATALOG = {
    "otrf_lsass": {
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip",
        "size": "~18 KB",
        "attack": "MITRE T1003.001 (LSASS dump via comsvcs.dll + Security 1102 audit clear)",
        "direct": True,
    },
    "otrf_mimikatz": {
        "url": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip",
        "size": "~700 KB",
        "attack": "MITRE T1003.001 (PowerShell Empire / Mimikatz LogonPasswords telemetry)",
        "direct": True,
    },
    "beth": {
        "kaggle": "katehighnam/beth-dataset",
        "size": "~1.1 GB CSV",
        "attack": "Linux eBPF host syscall intrusion detection (train/val/test chronological)",
        "direct": False,
    },
    "nf_unsw_nb15": {
        "kaggle": "dhoogla/nfunswnb15v2",
        "size": "~180 MB CSV/Parquet",
        "attack": "Standardized NetFlow v2 network intrusion benchmarks",
        "direct": False,
    },
    "lanl": {
        "url": "https://csr.lanl.gov/data/cyber1/",
        "size": "~12 GB compressed",
        "attack": "Enterprise auth, process, DNS, NetFlow (58 days, red-team lateral movement)",
        "direct": False,
    },
    "darpa_tc": {
        "url": "https://github.com/darpa-i2o/Transparent-Computing",
        "size": "Multi-GB",
        "attack": "Whole-system provenance graphs (KAIROS / MAGIC / FLASH / ORTHRUS benchmark)",
        "direct": False,
    },
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def download_and_convert(name: str, *, write_sample: bool = True) -> None:
    meta = CATALOG[name]
    if not meta["direct"]:
        print(f"[INFO] '{name}' ({meta['size']}) is a large external dataset.")
        print(f"       Purpose: {meta['attack']}")
        if "kaggle" in meta:
            print(f"       On Kaggle/Colab run:  kaggle datasets download -d {meta['kaggle']} -p data/raw/{name} --unzip")
        else:
            print(f"       Official source:      {meta['url']}")
        return

    raw_dir = ROOT / "data" / "raw" / "otrf"
    raw_dir.mkdir(parents=True, exist_ok=True)
    zip_path = raw_dir / f"{name}.zip"
    if not zip_path.exists():
        print(f"[DOWNLOAD] {name} ({meta['size']}) -> {zip_path}")
        urllib.request.urlretrieve(meta["url"], zip_path)
    else:
        print(f"[CACHE] Using existing {zip_path}")

    print(f"           sha256={sha256_file(zip_path)[:16]}...  bytes={zip_path.stat().st_size}")
    items = convert_otrf_zip(zip_path)
    attacks = sum(1 for x in items if x.label == 1)
    print(f"[CONVERT]  Parsed {len(items)} OCSF events ({attacks} labeled suspicious/attack, {len(items) - attacks} background)")

    out_dir = ROOT / "data" / ("samples/public_real" if write_sample else "processed")
    out_path = out_dir / f"{name}_ocsf.jsonl"
    n = save_jsonl(out_path, items)
    print(f"[SAVED]    {n} events -> {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Download & convert public cybersec datasets for Aegis-CTM")
    parser.add_argument("--list", action="store_true", help="List available public datasets")
    parser.add_argument("--dataset", choices=list(CATALOG.keys()) + ["all_small"], default="all_small")
    args = parser.parse_args()

    if args.list:
        for k, v in CATALOG.items():
            kind = "DIRECT" if v["direct"] else "EXTERNAL/KAGGLE"
            print(f"  - {k:14s} [{kind:15s}] {v['size']:>16s} | {v['attack']}")
        return

    targets = ["otrf_lsass", "otrf_mimikatz"] if args.dataset == "all_small" else [args.dataset]
    for name in targets:
        download_and_convert(name)


if __name__ == "__main__":
    main()
