#!/usr/bin/env python3
"""Detailed production-grade training script for Aegis-CTM on Kaggle / Google Colab.

Features:
  - Supports sample JSONL (``data/samples/``), custom converted OCSF JSONL
    (BETH / OTRF / NetFlow / DARPA TC), or scaled synthetic 9-domain streams
  - Tier presets loaded from ``configs/aegis_tiers.json`` (micro / base / fleet)
  - Mixed precision AMP (bf16 / fp16), AdamW, cosine LR decay with linear warmup
  - Gradient clipping, EMA target encoder update, effective-rank collapse guard
  - Chronological windowing (zero temporal leakage) + entity-isolated state option
  - Early stopping & best-checkpoint selection strictly on validation/calib split
  - Resume from checkpoint (``--resume``), dry-run validation (``--dry-run``)
  - Full final report: PR-AUC, ROC-AUC, MCC, Recall@FPR {1e-2, 1e-3, 1e-4, 1e-5},
    per-domain & per-campaign detection rates, latency p50/p95/p99 (ms/window),
    trimmed-quantile conformal gate metrics, CSV training curve, JSON + Markdown
    summary, and optional matplotlib plots (``training_curves.png``).

Example (Kaggle / Colab GPU):
    python scripts/train_aegis_ctm.py \\
        --data-source sample_jsonl \\
        --tier base \\
        --epochs 25 \\
        --amp bf16 \\
        --out-dir artifacts/run_base
"""

from __future__ import annotations

import argparse
import csv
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
from aegis_ctm.memory import _PROPAGATING_VERBS, birth_taint
from aegis_ctm.schema import D_CAP, D_SHAPE, D_TAINT, HIGH_RISK_TAINT_BITS, N_DOMAINS, N_ENTITY_TYPES, N_VERBS
from aegis_ctm.synthetic import LabeledEvent, generate_splits


# ---------------- Metrics Utilities ----------------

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


# ---------------- Data Loading & Windowing ----------------

def load_dataset_splits(args: argparse.Namespace) -> Tuple[List[LabeledEvent], List[LabeledEvent], List[LabeledEvent]]:
    if args.data_source == "sample_jsonl":
        sdir = ROOT / "data" / "samples"
        train = load_jsonl(sdir / "ocsf_train_benign.jsonl")
        calib = load_jsonl(sdir / "ocsf_calib_benign.jsonl")
        test = load_jsonl(sdir / "ocsf_test_mixed.jsonl")
        return train, calib, test
    if args.data_source == "custom_jsonl":
        if not (args.train_jsonl and args.calib_jsonl and args.test_jsonl):
            raise ValueError("--train-jsonl, --calib-jsonl, and --test-jsonl are required for custom_jsonl")
        return (
            load_jsonl(Path(args.train_jsonl)),
            load_jsonl(Path(args.calib_jsonl)),
            load_jsonl(Path(args.test_jsonl)),
        )
    splits = generate_splits(
        seed=args.seed,
        n_train=args.n_train,
        n_calib=args.n_calib,
        n_test_benign=args.n_test_benign,
        n_attacks_per_kind=args.n_attacks_per_kind,
        chaff_per_step=args.chaff,
        polymorphic=args.polymorphic,
        calib_poison_eps=args.calib_poison_eps,
        sleep_gap_sec=args.sleep_gap_sec,
        hard_mode=args.hard_mode,
    )
    return splits["train"], splits["calib"], splits["test"]


def events_to_windows(
    events: List[LabeledEvent],
    seq_len: int,
    stride: int,
    torch_mod,
    *,
    entity_grouped: bool = False,
) -> Dict[str, object]:
    """Convert chronological event stream into [N, T, ...] windows.

    If ``entity_grouped=True``, groups events by destination entity hash before
    windowing (preserving exact per-entity temporal causality!).
    """
    streams: List[List[LabeledEvent]]
    if entity_grouped:
        buckets: Dict[int, List[LabeledEvent]] = defaultdict(list)
        for it in events:
            buckets[it.event.dst.key_hash].append(it)
        streams = [sorted(v, key=lambda x: x.event.timestamp) for v in buckets.values() if len(v) >= seq_len]
    else:
        streams = [events]

    out = {
        "verb": [], "src_type": [], "dst_type": [], "domain": [],
        "cap": [], "shape": [], "taint": [], "phi_dt": [],
        "label": [], "campaign": [], "dom_name": [],
    }
    for stream in streams:
        last_ts: Dict[int, float] = {}
        ent_taint: Dict[int, List[float]] = {}
        verb, st, dt_t, dom, cap, shp, taint, phi, lbl, camps, dnames = (
            [], [], [], [], [], [], [], [], [], [], []
        )
        for item in stream:
            e = item.event
            prev = last_ts.get(e.dst.key_hash, e.timestamp)
            gap = max(0.0, e.timestamp - prev)
            last_ts[e.dst.key_hash] = e.timestamp
            bt = birth_taint(e, D_TAINT)
            st_old = ent_taint.get(e.src.key_hash, [0.0] * D_TAINT)
            dt_old = ent_taint.get(e.dst.key_hash, [0.0] * D_TAINT)
            pushes = e.verb in _PROPAGATING_VERBS
            cum = [
                max(dt_old[i] * 0.995, st_old[i] * 0.995 if pushes else 0.0, bt[i])
                for i in range(D_TAINT)
            ]
            ent_taint[e.dst.key_hash] = cum
            ent_taint[e.src.key_hash] = [
                max(st_old[i] * 0.995, bt[i] if i in HIGH_RISK_TAINT_BITS else 0.0)
                for i in range(D_TAINT)
            ]
            verb.append(int(e.verb))
            st.append(int(e.src.entity_type))
            dt_t.append(int(e.dst.entity_type))
            dom.append(int(e.domain))
            cap.append(list(e.cap.as_tuple()))
            sv = list(e.shape) if e.shape else [0.0] * D_SHAPE
            shp.append((sv + [0.0] * D_SHAPE)[:D_SHAPE])
            taint.append(cum)
            phi.append(math.log1p(gap / 1e-3))
            lbl.append(item.label)
            camps.append(item.campaign)
            dnames.append(e.domain.name)

        n_ev = len(stream)
        for start in range(0, max(1, n_ev - seq_len + 1), stride):
            end = start + seq_len
            if end > n_ev:
                break
            out["verb"].append(verb[start:end])
            out["src_type"].append(st[start:end])
            out["dst_type"].append(dt_t[start:end])
            out["domain"].append(dom[start:end])
            out["cap"].append(cap[start:end])
            out["shape"].append(shp[start:end])
            out["taint"].append(taint[start:end])
            out["phi_dt"].append(phi[start:end])
            out["label"].append(lbl[start:end])
            out["campaign"].append(camps[start:end])
            out["dom_name"].append(dnames[start:end])

    return {
        "verb": torch_mod.tensor(out["verb"], dtype=torch_mod.long),
        "src_type": torch_mod.tensor(out["src_type"], dtype=torch_mod.long),
        "dst_type": torch_mod.tensor(out["dst_type"], dtype=torch_mod.long),
        "domain": torch_mod.tensor(out["domain"], dtype=torch_mod.long),
        "cap": torch_mod.tensor(out["cap"], dtype=torch_mod.float32),
        "shape": torch_mod.tensor(out["shape"], dtype=torch_mod.float32),
        "taint": torch_mod.tensor(out["taint"], dtype=torch_mod.float32),
        "phi_dt": torch_mod.tensor(out["phi_dt"], dtype=torch_mod.float32),
        "label": torch_mod.tensor(out["label"], dtype=torch_mod.long),
        "campaign": out["campaign"],
        "dom_name": out["dom_name"],
    }


def _cosine_lr(step: int, total_steps: int, warmup_steps: int, max_lr: float, min_lr: float) -> float:
    if step < warmup_steps:
        return max_lr * float(step + 1) / float(max(1, warmup_steps))
    progress = float(step - warmup_steps) / float(max(1, total_steps - warmup_steps))
    progress = min(1.0, max(0.0, progress))
    return min_lr + 0.5 * (max_lr - min_lr) * (1.0 + math.cos(math.pi * progress))


def _save_curves(history: List[Dict[str, float]], out_path: Path) -> None:
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        return
    epochs = [h["epoch"] for h in history]
    fig, axes = plt.subplots(1, 3, figsize=(15, 4))
    axes[0].plot(epochs, [h["train_loss"] for h in history], label="train_loss")
    axes[0].plot(epochs, [h["val_loss"] for h in history], label="val_loss")
    axes[0].set_title("Total Loss"); axes[0].legend(); axes[0].grid(True, alpha=0.3)

    axes[1].plot(epochs, [h["inv_loss"] for h in history], label="JEPA inv")
    axes[1].plot(epochs, [h["reg_loss"] for h in history], label="SIGReg")
    axes[1].plot(epochs, [h["rollout_loss"] for h in history], label="Rollout")
    axes[1].set_title("Loss Components"); axes[1].legend(); axes[1].grid(True, alpha=0.3)

    axes[2].plot(epochs, [h["erank_ratio"] for h in history], label="erank/d", color="green")
    axes[2].axhline(0.5, color="red", linestyle="--", label="collapse warn")
    axes[2].set_title("Representation Health"); axes[2].set_ylim(0, 1.05); axes[2].legend(); axes[2].grid(True, alpha=0.3)

    fig.tight_layout()
    fig.savefig(out_path, dpi=140)
    plt.close(fig)


def main() -> None:
    p = argparse.ArgumentParser(description="Detailed Aegis-CTM GPU training & evaluation")
    p.add_argument("--data-source", choices=["sample_jsonl", "synthetic", "custom_jsonl"], default="sample_jsonl")
    p.add_argument("--train-jsonl", type=str, default="")
    p.add_argument("--calib-jsonl", type=str, default="")
    p.add_argument("--test-jsonl", type=str, default="")
    p.add_argument("--tier", choices=["micro", "base", "fleet"], default="base")
    p.add_argument("--loss-mode", choices=["jepa_sigreg", "jepa_vicreg", "recon_ae"], default="jepa_sigreg")
    p.add_argument("--sigreg-weight", type=float, default=5.0)
    p.add_argument("--ema-momentum", type=float, default=0.96)
    p.add_argument("--epochs", type=int, default=20)
    p.add_argument("--patience", type=int, default=6)
    p.add_argument("--seq-len", type=int, default=48)
    p.add_argument("--train-stride", type=int, default=12)
    p.add_argument("--batch-size", type=int, default=32)
    p.add_argument("--lr", type=float, default=1e-3)
    p.add_argument("--min-lr", type=float, default=5e-5)
    p.add_argument("--warmup-ratio", type=float, default=0.1)
    p.add_argument("--weight-decay", type=float, default=1e-4)
    p.add_argument("--grad-clip", type=float, default=1.0)
    p.add_argument("--amp", choices=["none", "fp16", "bf16"], default="none")
    p.add_argument("--entity-grouped", action="store_true")
    p.add_argument("--seed", type=int, default=42)
    # Synthetic options
    p.add_argument("--n-train", type=int, default=20000)
    p.add_argument("--n-calib", type=int, default=4000)
    p.add_argument("--n-test-benign", type=int, default=8000)
    p.add_argument("--n-attacks-per-kind", type=int, default=12)
    p.add_argument("--chaff", type=int, default=20)
    p.add_argument("--polymorphic", action="store_true")
    p.add_argument("--sleep-gap-sec", type=float, default=0.0)
    p.add_argument("--calib-poison-eps", type=float, default=0.02)
    p.add_argument("--hard-mode", action="store_true", help="Enable Markov benign workflows & 12% hard admin lookalikes")
    # Output / resume
    p.add_argument("--out-dir", type=str, default="artifacts/train_run")
    p.add_argument("--resume", type=str, default="")
    p.add_argument("--cpu-only", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="Load & verify splits without requiring PyTorch")
    args = p.parse_args()

    random.seed(args.seed)
    train_ev, calib_ev, test_ev = load_dataset_splits(args)
    print(f"[DATA] source={args.data_source} | train={len(train_ev)} | calib={len(calib_ev)} | "
          f"test={len(test_ev)} (attacks={sum(x.label for x in test_ev)})")

    if args.dry_run:
        print("[DRY-RUN] Data splits loaded & validated successfully.")
        return

    try:
        import torch
    except ImportError:
        print("[INFO] PyTorch is not installed locally. Run this script on Kaggle/Colab GPU (or pass --dry-run).")
        return

    from aegis_ctm.torch_model import AegisCTMTorch, TorchModelConfig

    torch.manual_seed(args.seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(args.seed)

    tier_cfg = json.loads((ROOT / "configs" / "aegis_tiers.json").read_text())["tiers"][args.tier]
    cfg = TorchModelConfig(
        n_verbs=N_VERBS,
        n_entity_types=N_ENTITY_TYPES,
        n_domains=N_DOMAINS,
        d_cap=D_CAP,
        d_shape=D_SHAPE,
        d_taint=D_TAINT,
        d_model=tier_cfg["d_model"],
        d_key=tier_cfg["d_key"],
        d_val=tier_cfg["d_val"],
        d_latent=tier_cfg["d_latent"],
        a_max_fast=tier_cfg["a_max_fast"],
        a_max_slow=tier_cfg["a_max_slow"],
        tau0_sec=tier_cfg["tau_0_sec"],
        ema_momentum=args.ema_momentum,
        sigreg_weight=args.sigreg_weight,
        loss_mode=args.loss_mode,
    )

    device = torch.device("cpu" if args.cpu_only else ("cuda" if torch.cuda.is_available() else "cpu"))
    use_amp = args.amp != "none" and device.type == "cuda"
    amp_dtype = torch.bfloat16 if args.amp == "bf16" else torch.float16
    print(f"[MODEL] tier={args.tier} | loss={args.loss_mode} | device={device} | amp={args.amp if use_amp else 'off'}")

    train_w = events_to_windows(train_ev, args.seq_len, args.train_stride, torch, entity_grouped=args.entity_grouped)
    calib_w = events_to_windows(calib_ev, args.seq_len, args.seq_len, torch, entity_grouped=args.entity_grouped)
    test_w = events_to_windows(test_ev, args.seq_len, args.seq_len, torch, entity_grouped=args.entity_grouped)
    n_train = train_w["verb"].shape[0]
    n_calib = calib_w["verb"].shape[0]
    n_test = test_w["verb"].shape[0]
    print(f"[WINDOWS] seq_len={args.seq_len} | train={n_train} | calib={n_calib} | test={n_test}")

    model = AegisCTMTorch(cfg).to(device)
    param_count = sum(x.numel() for x in model.parameters())
    print(f"[PARAMS] total={param_count:,}")

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=args.weight_decay)
    scaler = torch.amp.GradScaler("cuda", enabled=(use_amp and amp_dtype == torch.float16))

    start_epoch = 0
    best_val_loss = math.inf
    bad_epochs = 0
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    best_ckpt = out_dir / "aegis_ctm_best.pt"

    if args.resume and Path(args.resume).exists():
        ck = torch.load(args.resume, map_location=device)
        model.load_state_dict(ck["state_dict"])
        if "optimizer" in ck:
            optimizer.load_state_dict(ck["optimizer"])
        start_epoch = int(ck.get("epoch", 0))
        best_val_loss = float(ck.get("best_val_loss", math.inf))
        print(f"[RESUME] Loaded {args.resume} at epoch {start_epoch}")

    steps_per_epoch = max(1, math.ceil(n_train / args.batch_size))
    total_steps = args.epochs * steps_per_epoch
    warmup_steps = int(args.warmup_ratio * total_steps)
    global_step = start_epoch * steps_per_epoch
    tensor_keys = ("verb", "src_type", "dst_type", "domain", "cap", "shape", "taint", "phi_dt")

    history: List[Dict[str, float]] = []
    for epoch in range(start_epoch, args.epochs):
        model.train()
        perm = torch.randperm(n_train)
        sums = defaultdict(float)
        n_batches = 0
        t_ep = time.perf_counter()

        for i in range(0, n_train, args.batch_size):
            lr_now = _cosine_lr(global_step, total_steps, warmup_steps, args.lr, args.min_lr)
            for pg in optimizer.param_groups:
                pg["lr"] = lr_now
            idx = perm[i : i + args.batch_size]
            batch = {k: train_w[k][idx].to(device) for k in tensor_keys}
            optimizer.zero_grad(set_to_none=True)
            with torch.autocast(device_type=device.type, dtype=amp_dtype, enabled=use_amp):
                out = model(batch)
                loss = out["loss"]
            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            gn = float(torch.nn.utils.clip_grad_norm_(model.parameters(), args.grad_clip).item())
            scaler.step(optimizer)
            scaler.update()
            model.update_ema_target()

            sums["loss"] += float(loss.item())
            sums["inv"] += float(out["inv_loss"].item())
            sums["reg"] += float(out["reg_loss"].item())
            sums["roll"] += float(out["rollout_loss"].item())
            sums["erank"] += float(out["erank_ratio"].item())
            sums["gn"] += gn
            n_batches += 1
            global_step += 1

        # Validation strictly on held-out chronological benign calib split
        model.eval()
        val_sum = 0.0
        val_b = 0
        with torch.no_grad():
            for i in range(0, n_calib, args.batch_size):
                batch = {k: calib_w[k][i : i + args.batch_size].to(device) for k in tensor_keys}
                with torch.autocast(device_type=device.type, dtype=amp_dtype, enabled=use_amp):
                    val_sum += float(model(batch)["loss"].item())
                val_b += 1
        val_loss = val_sum / max(1, val_b)
        ep_sec = time.perf_counter() - t_ep

        row = {
            "epoch": epoch + 1,
            "lr": round(lr_now, 7),
            "train_loss": round(sums["loss"] / max(1, n_batches), 5),
            "inv_loss": round(sums["inv"] / max(1, n_batches), 5),
            "reg_loss": round(sums["reg"] / max(1, n_batches), 5),
            "rollout_loss": round(sums["roll"] / max(1, n_batches), 5),
            "val_loss": round(val_loss, 5),
            "erank_ratio": round(sums["erank"] / max(1, n_batches), 4),
            "grad_norm": round(sums["gn"] / max(1, n_batches), 4),
            "sec": round(ep_sec, 2),
        }
        history.append(row)
        print(f"ep {row['epoch']:02d}/{args.epochs} | tr={row['train_loss']:.4f} | val={row['val_loss']:.4f} | "
              f"inv={row['inv_loss']:.4f} reg={row['reg_loss']:.4f} | erank/d={row['erank_ratio']:.3f} | {ep_sec:.1f}s")

        if val_loss < best_val_loss:
            best_val_loss = val_loss
            bad_epochs = 0
            torch.save(
                {
                    "epoch": epoch + 1,
                    "best_val_loss": best_val_loss,
                    "config": cfg.__dict__,
                    "state_dict": model.state_dict(),
                    "optimizer": optimizer.state_dict(),
                },
                best_ckpt,
            )
        else:
            bad_epochs += 1
            if bad_epochs >= args.patience:
                print(f"[EARLY STOP] No val improvement for {args.patience} epochs.")
                break

    # Save CSV history & optional plots
    with (out_dir / "metrics_history.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(history[0].keys()))
        w.writeheader()
        w.writerows(history)
    _save_curves(history, out_dir / "training_curves.png")

    # Reload best checkpoint for final chronological evaluation
    best = torch.load(best_ckpt, map_location=device)
    model.load_state_dict(best["state_dict"])
    model.eval()

    cal_scores: List[float] = []
    with torch.no_grad():
        for i in range(0, n_calib, args.batch_size):
            batch = {k: calib_w[k][i : i + args.batch_size].to(device) for k in tensor_keys}
            cal_scores.extend(model(batch)["energy"].reshape(-1).cpu().tolist())

    test_scores: List[float] = []
    test_labels: List[int] = []
    test_camps: List[str] = []
    test_doms: List[str] = []
    latencies_ms: List[float] = []

    with torch.no_grad():
        for i in range(0, n_test, args.batch_size):
            batch = {k: test_w[k][i : i + args.batch_size].to(device) for k in tensor_keys}
            if device.type == "cuda":
                torch.cuda.synchronize()
            t0 = time.perf_counter()
            e = model(batch)["energy"].reshape(-1).cpu().tolist()
            if device.type == "cuda":
                torch.cuda.synchronize()
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            test_scores.extend(e)
            test_labels.extend(test_w["label"][i : i + args.batch_size].reshape(-1).tolist())
            for row_c in test_w["campaign"][i : i + args.batch_size]:
                test_camps.extend(row_c)
            for row_d in test_w["dom_name"][i : i + args.batch_size]:
                test_doms.extend(row_d)

    gate = TrimmedConformalGate(alpha_low=0.01, alpha_high=0.001, eps_contamination=args.calib_poison_eps, min_warmup=50)
    for s in cal_scores:
        gate.add_benign_score(s)
    thr = gate.trimmed_threshold(0.01)

    tp = sum(1 for s, y in zip(test_scores, test_labels) if y == 1 and s >= thr)
    fp = sum(1 for s, y in zip(test_scores, test_labels) if y == 0 and s >= thr)
    tn = sum(1 for s, y in zip(test_scores, test_labels) if y == 0 and s < thr)
    fn = sum(1 for s, y in zip(test_scores, test_labels) if y == 1 and s < thr)

    # Per-campaign detection breakdown
    camp_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "detected": 0})
    dom_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "detected": 0})
    for s, y, c, d in zip(test_scores, test_labels, test_camps, test_doms):
        if y == 1:
            camp_stats[c]["total"] += 1
            dom_stats[d]["total"] += 1
            if s >= thr:
                camp_stats[c]["detected"] += 1
                dom_stats[d]["detected"] += 1

    # Energy distribution diagnostic (spots calibration shift vs attack separation instantly)
    pos_e = [s for s, y in zip(test_scores, test_labels) if y == 1]
    neg_e = [s for s, y in zip(test_scores, test_labels) if y == 0]
    ev_per_batch = args.batch_size * args.seq_len

    report = {
        "args": vars(args),
        "params": param_count,
        "best_epoch": int(best["epoch"]),
        "best_val_loss": round(float(best["best_val_loss"]), 5),
        "pr_auc": round(_pr_auc(test_scores, test_labels), 4),
        "roc_auc": round(_roc_auc(test_scores, test_labels), 4),
        "mcc_at_gate": round(_mcc(tp, fp, tn, fn), 4),
        "gate_fpr": round(fp / max(1, fp + tn), 5),
        "gate_recall": round(tp / max(1, tp + fn), 4),
        "calib_p50": round(_percentile(cal_scores, 0.50), 5),
        "calib_p99": round(_percentile(cal_scores, 0.99), 5),
        "test_benign_p50": round(_percentile(neg_e, 0.50), 5),
        "test_benign_p99": round(_percentile(neg_e, 0.99), 5),
        "test_attack_p50": round(_percentile(pos_e, 0.50), 5),
        "recall_fpr_1e-2": round(_recall_at_fpr(test_scores, test_labels, 1e-2), 4),
        "recall_fpr_1e-3": round(_recall_at_fpr(test_scores, test_labels, 1e-3), 4),
        "recall_fpr_1e-4": round(_recall_at_fpr(test_scores, test_labels, 1e-4), 4),
        "recall_fpr_1e-5": round(_recall_at_fpr(test_scores, test_labels, 1e-5), 4),
        "latency_batch_p50_ms": round(_percentile(latencies_ms, 0.50), 3),
        "latency_batch_p95_ms": round(_percentile(latencies_ms, 0.95), 3),
        "latency_batch_p99_ms": round(_percentile(latencies_ms, 0.99), 3),
        "latency_per_event_p50_us": round((_percentile(latencies_ms, 0.50) * 1000.0) / max(1, ev_per_batch), 2),
        "per_campaign": {k: dict(v) for k, v in sorted(camp_stats.items())},
        "per_domain_attacks": {k: dict(v) for k, v in sorted(dom_stats.items())},
    }
    (out_dir / "training_report.json").write_text(json.dumps(report, indent=2))

    md = [
        f"# Aegis-CTM Training Report (`{args.tier}` / `{args.loss_mode}`)\n",
        f"- **Best epoch:** `{report['best_epoch']}` | **Params:** `{param_count:,}` | **Val loss:** `{report['best_val_loss']}`",
        f"- **PR-AUC:** `{report['pr_auc']}` | **ROC-AUC:** `{report['roc_auc']}` | **MCC:** `{report['mcc_at_gate']}`",
        f"- **Recall@FPR:** `1e-2={report['recall_fpr_1e-2']}` | `1e-3={report['recall_fpr_1e-3']}` | `1e-4={report['recall_fpr_1e-4']}` | `1e-5={report['recall_fpr_1e-5']}`",
        f"- **Trimmed Gate:** FPR=`{report['gate_fpr']}` | Recall=`{report['gate_recall']}`",
        f"- **Energy Dist:** cal_p50=`{report['calib_p50']}` cal_p99=`{report['calib_p99']}` | test_ben_p50=`{report['test_benign_p50']}` test_ben_p99=`{report['test_benign_p99']}` | test_atk_p50=`{report['test_attack_p50']}`",
        f"- **Latency:** batch p50=`{report['latency_batch_p50_ms']}ms` | **per-event p50=`{report['latency_per_event_p50_us']}us`**\n",
        "## Per-Campaign Detection",
        "| Campaign | Detected | Total | Rate |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for k, v in report["per_campaign"].items():
        rate = v["detected"] / max(1, v["total"])
        md.append(f"| `{k}` | {v['detected']} | {v['total']} | {rate:.1%} |")
    (out_dir / "training_report.md").write_text("\n".join(md) + "\n")
    print("\n" + "\n".join(md))


if __name__ == "__main__":
    main()
