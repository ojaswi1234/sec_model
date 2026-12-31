#!/usr/bin/env bash
# One-command auto-setup bootstrap for Kaggle & Google Colab notebooks.
# Usage inside a Colab/Kaggle cell:
#   !bash scripts/setup_colab_kaggle.sh
# Optional flags:
#   FETCH_KAGGLE=1 FETCH_OTRF=1 MAX_EVENTS=150000 bash scripts/setup_colab_kaggle.sh

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== [1/4] Checking Python & uv ==="
if ! command -v uv >/dev/null 2>&1; then
  echo "uv not found; installing uv fast bootstrap (or continuing with pip on failure)..."
  curl -LsSf https://astral.sh/uv/install.sh | sh || true
  export PATH="$HOME/.local/bin:$PATH"
fi

PY="python3"
if ! command -v python3 >/dev/null 2>&1; then
  PY="python"
fi
$PY --version

echo "=== [2/4] Running auto environment profiler & dataset integrator ==="
EXTRA_ARGS=(--install-deps --max-events "${MAX_EVENTS:-100000}")
if [[ "${FETCH_OTRF:-0}" == "1" ]]; then
  EXTRA_ARGS+=(--fetch-small-otrf)
fi
if [[ "${FETCH_KAGGLE:-0}" == "1" ]]; then
  EXTRA_ARGS+=(--fetch-kaggle)
fi
$PY scripts/setup_cloud_env.py "${EXTRA_ARGS[@]}"

echo "=== [3/4] Running math verification & unit tests ==="
$PY scripts/verify_phase1_math.py
if $PY -c "import pytest" >/dev/null 2>&1; then
  $PY -m pytest -q
fi

echo "=== [4/4] Ready! Run the printed [NEXT COMMAND] or train_ablation_colab.py ==="
