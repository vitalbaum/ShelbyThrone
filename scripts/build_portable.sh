#!/usr/bin/env bash
# ShelbyThrone — сборка портативной версии нативного Rust-клиента (Windows).
# Обёртка для Git Bash / MSYS2 / Cygwin: вызывает build_portable.ps1 в Windows PowerShell.
# Вся логика — в .ps1: cargo build --release в native\, cargo test --release --lib
# (если не -SkipTests), копирование exe/resources, проверка ключевых файлов и валидация .srs.
#
# Примеры:
#   ./build_portable.sh
#   ./build_portable.sh -SkipTests
#   ./build_portable.sh -SkipBuild
#   ./build_portable.sh -SourceDir /c/path/to/ShelbyThrone_src -CargoOffline
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*|Windows_NT) ;;
  *)
    echo "[build] build_portable.sh рассчитан на Git Bash / MSYS2 / Cygwin под Windows." >&2
    echo "[build] В WSL/Linux запустите Windows PowerShell: powershell.exe -File build_portable.ps1" >&2
    exit 1
    ;;
esac

PS_SCRIPT=""
for candidate in "$SCRIPT_DIR/build_portable.ps1" "$SCRIPT_DIR/scripts/build_portable.ps1"; do
  if [ -f "$candidate" ]; then PS_SCRIPT="$candidate"; break; fi
done
if [ -z "$PS_SCRIPT" ]; then
  echo "[build] Не найден build_portable.ps1 рядом со скриптом." >&2
  exit 1
fi

POWERSHELL=""
for candidate in powershell.exe pwsh.exe pwsh; do
  if command -v "$candidate" >/dev/null 2>&1; then POWERSHELL="$candidate"; break; fi
done
if [ -z "$POWERSHELL" ]; then
  echo "[build] Не найден PowerShell (powershell.exe / pwsh). Установите Windows PowerShell 5.1+." >&2
  exit 1
fi

echo "[build] $POWERSHELL -File $PS_SCRIPT $*"
exec "$POWERSHELL" -NoProfile -ExecutionPolicy Bypass -File "$PS_SCRIPT" "$@"
