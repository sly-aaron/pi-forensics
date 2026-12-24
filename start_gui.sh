#!/usr/bin/env bash
set -euo pipefail

# macOS defaults to a 256 soft open-file limit; raise safely for concurrent workers.
ulimit -n 4096 2>/dev/null || true

# Switch to the project root (folder containing this script).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${ROOT_DIR}"

# Prepend project venv, local tool bins, Homebrew (macOS ARM64/Intel), and user bin to PATH.
for extra_dir in \
  "${ROOT_DIR}/.venv/bin" \
  "${ROOT_DIR}/.tools-macos/bin" \
  "${ROOT_DIR}/.tools-linux/bin" \
  "/opt/homebrew/opt/mysql-client/bin" \
  "/opt/homebrew/bin" \
  "/usr/local/bin" \
  "${HOME}/.local/bin"; do
  if [[ -d "${extra_dir}" ]]; then
    case ":${PATH}:" in
      *":${extra_dir}:"*) ;;
      *) export PATH="${extra_dir}:${PATH}" ;;
    esac
  fi
done

TASK="${1:-demo-case}"
PORT="${2:-8765}"
TOKEN="${3:-}"

_py_ge_311() {
  "$1" -I -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}

PYTHON_BIN="${PYTHON_BIN:-}"
if [[ -z "${PYTHON_BIN}" ]]; then
  for cand in \
    "${ROOT_DIR}/.venv/bin/python3" \
    "${ROOT_DIR}/.venv/bin/python" \
    "python3.14" "python3.13" "python3.12" "python3.11" \
    "/opt/homebrew/bin/python3" \
    "/usr/local/bin/python3" \
    "python3" "python"; do
    resolved=""
    if [[ "${cand}" == /* ]]; then
      [[ -x "${cand}" ]] && resolved="${cand}"
    else
      resolved="$(command -v "${cand}" 2>/dev/null || true)"
    fi
    if [[ -n "${resolved}" ]] && _py_ge_311 "${resolved}"; then
      PYTHON_BIN="${resolved}"
      break
    fi
  done
fi

if [[ -z "${PYTHON_BIN}" ]]; then
  echo "[ERROR] Python 3.11+ not found (macOS system /usr/bin/python3 is 3.9 and unsupported)." >&2
  echo "        Create .venv with Python 3.11+ (e.g. 'uv venv --python 3.13 .venv') or set PYTHON_BIN." >&2
  exit 1
fi

if ! _py_ge_311 "${PYTHON_BIN}"; then
  PY_VER="$("${PYTHON_BIN}" --version 2>&1 || true)"
  echo "[ERROR] ${PYTHON_BIN} (${PY_VER}) is older than Python 3.11." >&2
  exit 1
fi

PY_VER="$("${PYTHON_BIN}" --version 2>&1 || true)"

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
  Python: ${PYTHON_BIN} (${PY_VER})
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
  ${OPEN_ARGS[@]+"${OPEN_ARGS[@]}"}
