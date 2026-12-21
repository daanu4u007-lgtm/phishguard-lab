#!/usr/bin/env bash
# PhishGuard Lab setup script for Ubuntu 24.04 and Ubuntu 26.04.
# Safe to rerun (idempotent). Never overwrites an existing .env file.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_DIR}/venv"

echo "=== PhishGuard Lab Setup ==="
echo "Project directory: ${PROJECT_DIR}"

if [ "${EUID}" -eq 0 ]; then
  echo "Please run setup.sh as your normal desktop user (not root). sudo will be used only for apt."
  exit 1
fi

echo "[1/5] Installing required Ubuntu system packages..."
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update -y
  sudo apt-get install -y --no-install-recommends \
    python3 \
    python3-venv \
    python3-pip \
    libnotify-bin \
    ca-certificates
else
  echo "Note: apt-get not found; please ensure Python 3, venv, pip, and notify-send are installed."
fi

echo "[2/5] Preparing Python virtual environment..."
if [ ! -d "${VENV_DIR}" ]; then
  python3 -m venv "${VENV_DIR}"
fi
"${VENV_DIR}/bin/python" -m pip install --upgrade pip
"${VENV_DIR}/bin/pip" install -r "${PROJECT_DIR}/requirements.txt"

echo "[3/5] Creating runtime directories and permissions..."
mkdir -p "${PROJECT_DIR}/data" "${PROJECT_DIR}/logs" "${PROJECT_DIR}/certs"
chmod 700 "${PROJECT_DIR}/data" "${PROJECT_DIR}/logs" "${PROJECT_DIR}/certs"

if [ ! -f "${PROJECT_DIR}/.env" ]; then
  cp "${PROJECT_DIR}/.env.example" "${PROJECT_DIR}/.env"
  chmod 600 "${PROJECT_DIR}/.env"
  echo "Created .env from .env.example (mode 600)."
else
  chmod 600 "${PROJECT_DIR}/.env"
  echo "Existing .env preserved (mode 600 verified)."
fi

chmod +x "${PROJECT_DIR}/setup.sh" "${PROJECT_DIR}/run.sh"
chmod +x "${PROJECT_DIR}/scripts/test_imap_conn.py" "${PROJECT_DIR}/scripts/test_vt_conn.py"

echo "[4/5] Verifying app modules load cleanly..."
"${VENV_DIR}/bin/python" -c "import phishguard.web; print('PhishGuard Lab modules OK')"

echo "[5/5] Installing desktop launcher..."
DESKTOP_DIR="${HOME}/.local/share/applications"
mkdir -p "${DESKTOP_DIR}"
LAUNCHER_PATH="${DESKTOP_DIR}/phishguard-lab.desktop"
cat > "${LAUNCHER_PATH}" <<EOF
[Desktop Entry]
Type=Application
Name=PhishGuard Lab
Comment=Local phishing detection lab dashboard (127.0.0.1:5000)
Exec=${PROJECT_DIR}/run.sh
Path=${PROJECT_DIR}
Icon=${PROJECT_DIR}/phishguard/static/img/icon.svg
Terminal=true
Categories=Security;Utility;Network;
EOF
chmod +x "${LAUNCHER_PATH}"

if [ -d "${HOME}/Desktop" ]; then
  cp "${LAUNCHER_PATH}" "${HOME}/Desktop/phishguard-lab.desktop"
  chmod +x "${HOME}/Desktop/phishguard-lab.desktop"
  if command -v gio >/dev/null 2>&1; then
    gio set "${HOME}/Desktop/phishguard-lab.desktop" metadata::trusted true 2>/dev/null || true
  fi
fi

echo ""
echo "=== Setup Complete ==="
echo "Start PhishGuard Lab with:"
echo "  ${PROJECT_DIR}/run.sh"
echo "Then open http://127.0.0.1:5000 in your browser."
