#!/usr/bin/env python3
"""Turnkey Kaggle / Google Colab GPU training & A0-A6 ablation runner for Aegis-CTM.

Usage on Kaggle / Colab:
    uv pip install -e ".[ml]"   # or pip install torch numpy
    python scripts/train_ablation_colab.py --epochs 12 --seq-len 64 --batch-size 32

Saves:
  - artifacts/ablation_results.json
  - artifacts/ablation_summary.md
  - checkpoints/aegis_ctm_best.pt
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis_ctm.conformal import TrimmedConformalGate
from aegis_ctm.engine import AegisEngine
from aegis_ctm.memory import _PROPAGATING_VERBS, birth_taint
from aegis_ctm.purple import evaluate_stream
from aegis_ctm.schema import D_SHAPE, D_TAINT, HIGH_RISK_TAINT_BITS
from aegis_ctm.synthetic import LabeledEvent, generate_splits


def _events_to_windows(
    events: List[LabeledEvent],
    seq_len: int,
    stride: int,
    torch_mod,
) -> Dict[str, object]:
    """Pack chronological events with TRUE cumulative causal taint (no future leak!)."""
    n_ev = len(events)
    verb, st, dt_t, dom, cap, shp, taint, phi, lbl = [], [], [], [], [], [], [], [], []
    last_ts: Dict[int, float] = {}
    ent_taint: Dict[int, List[float]] = {}
    for item in events:
        e = item.event
        prev = last_ts.get(e.dst.key_hash, e.timestamp)
        gap = max(0.0, e.timestamp - prev)
        last_ts[e.dst.key_hash] = e.timestamp
        bt = birth_taint(e, D_TAINT)
        st_old = ent_taint.get(e.src.key_hash, [0.0] * D_TAINT)
        dt_old = ent_taint.get(e.dst.key_hash, [0.0] * D_TAINT)
        pushes = e.verb in _PROPAGATING_VERBS
        # Directional taint: READ pulls into src only; never infects shared benign dst files!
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
        s = list(e.shape) if e.shape else [0.0] * D_SHAPE
        shp.append((s + [0.0] * D_SHAPE)[:D_SHAPE])
        taint.append(cum)
        phi.append(math.log1p(gap / 1e-3))
        lbl.append(item.label)

    windows = {
        "verb": [], "src_type": [], "dst_type": [], "domain": [],
        "cap": [], "shape": [], "taint": [], "phi_dt": [], "label": [],
    }
    for start in range(0, max(1, n_ev - seq_len + 1), stride):
        end = start + seq_len
        if end > n_ev:
            break
        windows["verb"].append(verb[start:end])
        windows["src_type"].append(st[start:end])
        windows["dst_type"].append(dt_t[start:end])
        windows["domain"].append(dom[start:end])
        windows["cap"].append(cap[start:end])
        windows["shape"].append(shp[start:end])
        windows["taint"].append(taint[start:end])
        windows["phi_dt"].append(phi[start:end])
        windows["label"].append(lbl[start:end])

    return {
        "verb": torch_mod.tensor(windows["verb"], dtype=torch_mod.long),
        "src_type": torch_mod.tensor(windows["src_type"], dtype=torch_mod.long),
        "dst_type": torch_mod.tensor(windows["dst_type"], dtype=torch_mod.long),
        "domain": torch_mod.tensor(windows["domain"], dtype=torch_mod.long),
        "cap": torch_mod.tensor(windows["cap"], dtype=torch_mod.float32),
        "shape": torch_mod.tensor(windows["shape"], dtype=torch_mod.float32),
        "taint": torch_mod.tensor(windows["taint"], dtype=torch_mod.float32),
        "phi_dt": torch_mod.tensor(windows["phi_dt"], dtype=torch_mod.float32),
        "label": torch_mod.tensor(windows["label"], dtype=torch_mod.long),
    }


def _recall_at_fpr(scores: List[float], labels: List[int], target_fpr: float) -> float:
    neg = sorted([s for s, y in zip(scores, labels) if y == 0], reverse=True)
    pos = [s for s, y in zip(scores, labels) if y == 1]
    if not neg or not pos:
        return 0.0
    idx = max(0, min(len(neg) - 1, int(math.floor(target_fpr * len(neg)))))
    thr = neg[idx]
    return sum(1 for s in pos if s > thr) / len(pos)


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


def run_ablation_variant(
    name: str,
    cfg,
    train_w: Dict[str, object],
    calib_w: Dict[str, object],
    test_w: Dict[str, object],
    *,
    epochs: int,
    batch_size: int,
    lr: float,
    device,
    torch_mod,
    save_path: Path | None = None,
) -> Dict[str, object]:
    from aegis_ctm.torch_model import AegisCTMTorch

    model = AegisCTMTorch(cfg).to(device)
    opt = torch_mod.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    n_train = train_w["verb"].shape[0]
    t0 = time.perf_counter()
    last_erank = last_erank_x = last_erank_y = 0.0
    last_loss = 0.0

    for ep in range(epochs):
        model.train()
        perm = torch_mod.randperm(n_train)
        for i in range(0, n_train, batch_size):
            idx = perm[i : i + batch_size]
            batch = {k: v[idx].to(device) for k, v in train_w.items() if k != "label"}
            opt.zero_grad(set_to_none=True)
            out = model(batch)
            out["loss"].backward()
            torch_mod.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            model.update_ema_target()
            last_erank = float(out["erank_ratio"].item())
            last_erank_x = float(out["erank_x_ratio"].item())
            last_erank_y = float(out["erank_y_ratio"].item())
            last_loss = float(out["loss"].item())

    train_sec = time.perf_counter() - t0

    # Calibration & Test scoring (strictly eval mode, zero peeking)
    model.eval()
    with torch_mod.no_grad():
        cal_scores: List[float] = []
        for i in range(0, calib_w["verb"].shape[0], batch_size):
            b = {k: v[i : i + batch_size].to(device) for k, v in calib_w.items() if k != "label"}
            cal_scores.extend(model(b)["energy"].reshape(-1).cpu().tolist())

        test_scores: List[float] = []
        test_labels: List[int] = []
        for i in range(0, test_w["verb"].shape[0], batch_size):
            b = {k: v[i : i + batch_size].to(device) for k, v in test_w.items() if k != "label"}
            test_scores.extend(model(b)["energy"].reshape(-1).cpu().tolist())
            test_labels.extend(test_w["label"][i : i + batch_size].reshape(-1).tolist())

    gate = TrimmedConformalGate(alpha_low=0.01, alpha_high=0.001, eps_contamination=0.02, min_warmup=50)
    for s in cal_scores:
        gate.add_benign_score(s)
    thr = gate.trimmed_threshold(0.01)
    neg_fp = sum(1 for s, y in zip(test_scores, test_labels) if y == 0 and s >= thr)
    neg_n = max(1, sum(1 for y in test_labels if y == 0))
    pos_tp = sum(1 for s, y in zip(test_scores, test_labels) if y == 1 and s >= thr)
    pos_n = max(1, sum(1 for y in test_labels if y == 1))

    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        torch_mod.save({"config": cfg.__dict__, "state_dict": model.state_dict()}, save_path)

    pos_scores = [s for s, y in zip(test_scores, test_labels) if y == 1]
    neg_scores = [s for s, y in zip(test_scores, test_labels) if y == 0]
    mean_pos_e = sum(pos_scores) / max(1, len(pos_scores))
    mean_neg_e = sum(neg_scores) / max(1, len(neg_scores))

    return {
        "variant": name,
        "params": sum(p.numel() for p in model.parameters()),
        "train_sec": round(train_sec, 2),
        "final_loss": round(last_loss, 5),
        "erank_ratio": round(last_erank, 4),
        "erank_x": round(last_erank_x, 4),
        "erank_y": round(last_erank_y, 4),
        "energy_ratio_atk_ben": round(mean_pos_e / max(1e-6, mean_neg_e), 3),
        "pr_auc": round(_pr_auc(test_scores, test_labels), 4),
        "recall_fpr_1e-2": round(_recall_at_fpr(test_scores, test_labels, 1e-2), 4),
        "recall_fpr_1e-3": round(_recall_at_fpr(test_scores, test_labels, 1e-3), 4),
        "recall_fpr_1e-4": round(_recall_at_fpr(test_scores, test_labels, 1e-4), 4),
        "trimmed_gate_fpr": round(neg_fp / neg_n, 4),
        "trimmed_gate_recall": round(pos_tp / pos_n, 4),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Aegis-CTM Kaggle/Colab A0-A6 ablation runner")
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--seq-len", type=int, default=48)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--lr", type=float, default=1e-3)
    parser.add_argument("--n-train", type=int, default=12000)
    parser.add_argument("--n-calib", type=int, default=3000)
    parser.add_argument("--n-test-benign", type=int, default=6000)
    parser.add_argument("--chaff", type=int, default=20, help="Additive mimicry chaff events per attack step")
    parser.add_argument("--calib-poison-eps", type=float, default=0.02)
    parser.add_argument("--out-dir", type=str, default="artifacts")
    parser.add_argument("--cpu-only", action="store_true")
    args = parser.parse_args()

    print("=== Generating chronological 10-domain HARD splits (LOTL lookalikes + Markov workflows) ===", flush=True)
    splits = generate_splits(
        seed=42,
        n_train=args.n_train,
        n_calib=args.n_calib,
        n_test_benign=args.n_test_benign,
        n_attacks_per_kind=10,
        chaff_per_step=args.chaff,
        calib_poison_eps=args.calib_poison_eps,
        hard_mode=True,
    )

    # Pure-Python full streaming reference check (A5/A6 integrated engine)
    eng = AegisEngine()
    eng_metrics, _ = evaluate_stream(eng, splits["calib"], splits["test"])
    print(f"[Streaming Engine Baseline] PR-AUC={eng_metrics.pr_auc:.4f} | "
          f"Recall@1e-3={eng_metrics.recall_at_fpr_1e_3:.4f} | "
          f"CampaignDet={eng_metrics.campaign_detection_rate:.2%} | "
          f"QoA_nodes={eng_metrics.mean_subgraph_nodes:.1f}")

    try:
        import torch
    except ImportError:
        print("\n[INFO] PyTorch not installed in this environment.")
        print("       Run this script on Kaggle / Google Colab (GPU) with `pip install torch`.")
        return

    from aegis_ctm.torch_model import TorchModelConfig

    device = torch.device("cpu" if args.cpu_only else ("cuda" if torch.cuda.is_available() else "cpu"))
    print(f"=== Running PyTorch A1-A4 Ablation Ladder on device: {device} ===")

    train_w = _events_to_windows(splits["train"], args.seq_len, stride=12, torch_mod=torch)
    calib_w = _events_to_windows(splits["calib"], args.seq_len, stride=args.seq_len, torch_mod=torch)
    test_w = _events_to_windows(splits["test"], args.seq_len, stride=args.seq_len, torch_mod=torch)

    # Make sure SIGReg also uses the scaled 5.0 weight for hard_mode anti-collapse
    variants = [
        ("A1_stateless_no_cap", TorchModelConfig(use_cap=False, use_delta_cfc=False, use_taint=False, loss_mode="recon_ae")),
        ("A2_delta_cfc_recon", TorchModelConfig(use_cap=True, use_delta_cfc=True, use_taint=False, loss_mode="recon_ae")),
        ("A3_delta_cfc_taint_recon", TorchModelConfig(use_cap=True, use_delta_cfc=True, use_taint=True, loss_mode="recon_ae")),
        ("A4a_jepa_vicreg", TorchModelConfig(use_cap=True, use_delta_cfc=True, use_taint=True, loss_mode="jepa_vicreg", sigreg_weight=1.0)),
        ("A4b_jepa_sigreg_full", TorchModelConfig(use_cap=True, use_delta_cfc=True, use_taint=True, loss_mode="jepa_sigreg", sigreg_weight=5.0)),
    ]

    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = ROOT / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    ckpt_dir = ROOT / "checkpoints"

    results = []
    for name, cfg in variants:
        ckpt = ckpt_dir / "aegis_ctm_best.pt" if name == "A4b_jepa_sigreg_full" else None
        res = run_ablation_variant(
            name, cfg, train_w, calib_w, test_w,
            epochs=args.epochs, batch_size=args.batch_size, lr=args.lr,
            device=device, torch_mod=torch, save_path=ckpt,
        )
        results.append(res)
        print(res, flush=True)
        if name == "A1_stateless_no_cap" and res["pr_auc"] > 0.85:
            print("[WARN] A1 stateless baseline exceeded PR-AUC 0.85; benchmark marginals may be too easy!", flush=True)

    payload = {"streaming_engine": eng_metrics.__dict__, "ablations": results, "args": vars(args)}
    (out_dir / "ablation_results.json").write_text(json.dumps(payload, indent=2))

    md = [
        "# Aegis-CTM Ablation Results\n",
        f"- **Device:** `{device}` | **Chaff/step:** `{args.chaff}` | **Poison eps:** `{args.calib_poison_eps}`\n",
        f"- **Full Streaming Engine (with Invariants + Elastic S0–S4):** PR-AUC `{eng_metrics.pr_auc:.4f}`, "
        f"CampaignDet `{eng_metrics.campaign_detection_rate:.1%}`, QoA nodes `{eng_metrics.mean_subgraph_nodes:.1f}`\n",
        "| Variant | Params | PR-AUC | R@1e-2 | R@1e-3 | R@1e-4 | Gate FPR | Gate Recall | Atk/Ben E | erank(z/x/y) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in results:
        md.append(
            f"| `{r['variant']}` | {r['params']} | {r['pr_auc']} | {r['recall_fpr_1e-2']} | "
            f"{r['recall_fpr_1e-3']} | {r['recall_fpr_1e-4']} | {r['trimmed_gate_fpr']} | "
            f"{r['trimmed_gate_recall']} | {r['energy_ratio_atk_ben']}x | "
            f"{r['erank_ratio']}/{r['erank_x']}/{r['erank_y']} |"
        )
    (out_dir / "ablation_summary.md").write_text("\n".join(md) + "\n")
    print(f"\nSaved results to {out_dir}/ablation_results.json and ablation_summary.md")


if __name__ == "__main__":
    main()
