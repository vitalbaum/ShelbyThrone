#!/usr/bin/env bash
# ShelbyThrone — загрузка закреплённых версий ядер (sing-box 1.14.9, Xray 26.11.9, wintun.dll).
# Обёртка для Git Bash / MSYS2 / Cygwin: вызывает fetch_cores.ps1 в Windows PowerShell.
# Логика полностью в .ps1 (идемпотентно, проверяет версии, кэширует архивы в .cache/downloads).
#
# Примеры:
#   ./fetch_cores.sh
#   ./fetch_cores.sh -Force
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PS_SCRIPT="$SCRIPT_DIR/fetch_cores.ps1"
if [ ! -f "$PS_SCRIPT" ]; then
  echo "[cores] Не найден fetch_cores.ps1 рядом со скриптом." >&2
  exit 1
fi

POWERSHELL=""
for candidate in powershell.exe pwsh.exe pwsh; do
  if command -v "$candidate" >/dev/null 2>&1; then POWERSHELL="$candidate"; break; fi
done
if [ -z "$POWERSHELL" ]; then
  echo "[cores] Не найден PowerShell (powershell.exe / pwsh). Нужен Windows PowerShell 5.1+." >&2
  exit 1
fi

echo "[cores] $POWERSHELL -File $PS_SCRIPT $*"
exec "$POWERSHELL" -NoProfile -ExecutionPolicy Bypass -File "$PS_SCRIPT" "$@"
