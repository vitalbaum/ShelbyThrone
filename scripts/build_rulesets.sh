#!/usr/bin/env bash
# ShelbyThrone — сборка .srs (forkop-lists + кастомные), registry.json, manifest.json и QA-отчёта.
# Обёртка для Git Bash / MSYS2 / Cygwin: вызывает build_rulesets.ps1 в Windows PowerShell.
# Логика полностью в .ps1 (скачивание, проверка sha256, компиляция sing-box, валидация).
#
# Примеры:
#   ./build_rulesets.sh
#   ./build_rulesets.sh -Tag 2026-12-13-1637
#   ./build_rulesets.sh -Offline
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PS_SCRIPT="$SCRIPT_DIR/build_rulesets.ps1"
if [ ! -f "$PS_SCRIPT" ]; then
  echo "[rulesets] Не найден build_rulesets.ps1 рядом со скриптом." >&2
  exit 1
fi

POWERSHELL=""
for candidate in powershell.exe pwsh.exe pwsh; do
  if command -v "$candidate" >/dev/null 2>&1; then POWERSHELL="$candidate"; break; fi
done
if [ -z "$POWERSHELL" ]; then
  echo "[rulesets] Не найден PowerShell (powershell.exe / pwsh). Нужен Windows PowerShell 5.1+." >&2
  exit 1
fi

echo "[rulesets] $POWERSHELL -File $PS_SCRIPT $*"
exec "$POWERSHELL" -NoProfile -ExecutionPolicy Bypass -File "$PS_SCRIPT" "$@"
