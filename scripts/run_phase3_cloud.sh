#!/usr/bin/env bash
# Turnkey Phase 3 Real-World Benchmark Runner for Kaggle / Google Colab GPU.
# Runs head-to-head benchmarks (B0, B1, B2, B3_GRU, Aegis-CTM, Isolated, Hybrid)
# across integrated real datasets (NF-UNSW-NB15-v2, BETH, OTRF) + hard_synth.

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MAX_EVENTS="${MAX_EVENTS:-120000}"
EPOCHS="${EPOCHS:-25}"

echo "=== [1/3] Auto-setup & real dataset integration (max_events=$MAX_EVENTS) ==="
ARGS=(--install-deps --fetch-small-otrf --max-events "$MAX_EVENTS")
if [[ "${FETCH_KAGGLE:-0}" == "1" ]]; then
  if [[ -f "$HOME/.kaggle/kaggle.json" ]] || [[ -n "${KAGGLE_USERNAME:-}" && -n "${KAGGLE_KEY:-}" ]]; then
    ARGS+=(--fetch-kaggle)
  else
    echo "[WARN] FETCH_KAGGLE=1 requested, but ~/.kaggle/kaggle.json (or KAGGLE_USERNAME/KAGGLE_KEY) is missing."
  fi
fi
python3 scripts/setup_cloud_env.py "${ARGS[@]}"

echo "=== [2/3] Running Phase 3 benchmarks ==="
python3 scripts/train_phase3_real.py --dataset hard_synth --tier base --epochs "$EPOCHS" --amp fp16
python3 scripts/train_phase3_real.py --dataset hard_seq --tier base --epochs "$EPOCHS" --amp fp16
if [[ -f data/processed/netflow/train.jsonl ]] && [[ $(wc -l < data/processed/netflow/train.jsonl) -ge 500 ]]; then
  python3 scripts/train_phase3_real.py --dataset netflow --tier base --epochs "$EPOCHS" --amp fp16
else
  echo "[SKIP] data/processed/netflow missing or <500 train rows (attach/fetch real NF-UNSW-NB15-v2)."
fi
if [[ -f data/processed/beth/train.jsonl ]] && [[ $(wc -l < data/processed/beth/train.jsonl) -ge 500 ]]; then
  python3 scripts/train_phase3_real.py --dataset beth --tier base --epochs "$EPOCHS" --amp fp16
else
  echo "[SKIP] data/processed/beth missing or <500 train rows (attach/fetch real BETH)."
fi
if [[ -f data/samples/public_real/otrf_lsass_ocsf.jsonl ]]; then
  python3 scripts/train_phase3_real.py --dataset otrf --tier micro --epochs "$EPOCHS" --amp fp16
fi

echo "=== [3/3] Phase 3 complete! Reports under artifacts/phase3/*/phase3_report.md ==="
