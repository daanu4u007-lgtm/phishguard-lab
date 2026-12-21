#!/usr/bin/env bash
# Launch PhishGuard Lab locally on http://127.0.0.1:5000 (debug OFF).
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PYTHON="${PROJECT_DIR}/venv/bin/python"

if [ ! -x "${VENV_PYTHON}" ]; then
  echo "Virtual environment not found. Please run ./setup.sh first."
  exit 1
fi

cd "${PROJECT_DIR}"
echo "Starting PhishGuard Lab on http://127.0.0.1:5000 (press Ctrl+C to stop)..."
echo "Protection is OFF at launch until you click Start Protection in the dashboard."
exec "${VENV_PYTHON}" "${PROJECT_DIR}/app.py"
