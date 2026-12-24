#!/usr/bin/env bash
set -euo pipefail

# macOS defaults to a 256 soft open-file limit; raise safely for concurrent workers.
ulimit -n 4096 2>/dev/null || true

# Switch to the project root (folder containing this script).
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

TASK="${1:-demo-case}"
PORT="${2:-8765}"
TOKEN="${3:-}"

PYTHON_BIN="${PYTHON_BIN:-}"
if [[ -z "${PYTHON_BIN}" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
  elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
  else
    echo "[ERROR] python3 not found. Install Python 3.11+ or set PYTHON_BIN." >&2
    exit 1
  fi
fi

if [[ -z "${TOKEN}" ]]; then
  TOKEN="$("${PYTHON_BIN}" -I -X utf8 -c 'import secrets; print(secrets.token_urlsafe(12))')"
fi
if [[ -z "${TOKEN}" ]]; then
  echo "[ERROR] failed to generate token." >&2
  exit 1
fi

OPEN_ARGS=(--open)
if [[ "${PF_NO_BROWSER:-0}" == "1" ]]; then
  OPEN_ARGS=()
fi

cat <<EOF

============================================================
  pi-forensics Control GUI
------------------------------------------------------------
  Task  : ${TASK}
  Port  : ${PORT}
  Token : ${TOKEN}

  Local : http://127.0.0.1:${PORT}/
  Login : http://127.0.0.1:${PORT}/?token=${TOKEN}

  Enter the token on first open.
  Press Ctrl+C to stop the GUI server.
============================================================

EOF

exec "${PYTHON_BIN}" -I -X utf8 gui/server.py \
  --task "${TASK}" \
  --port "${PORT}" \
  --lan \
  --token "${TOKEN}" \
  "${OPEN_ARGS[@]}"
