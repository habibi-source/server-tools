#!/usr/bin/env bash
# Installer tracking-cve + ambil-cve + cocokkan-cve ke /usr/local/bin.
# Idempotent: aman dijalankan berulang. Butuh python3.
set -euo pipefail

BASE_URL="https://raw.githubusercontent.com/habibi-source/server-tools/main/tracking-cve"
DEST_DIR="${TRACKING_CVE_DEST_DIR:-${COCOKKAN_CVE_DEST_DIR:-/usr/local/bin}}"

if [ "$DEST_DIR" = "/usr/local/bin" ] && [ "$(id -u)" -ne 0 ]; then
  echo "Jalankan dengan sudo: curl -fsSL $BASE_URL/install.sh | sudo bash" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 tidak ditemukan, install dulu (apt install python3 / dnf install python3)." >&2
  exit 1
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo "")"
mkdir -p "$DEST_DIR"
for tool in cocokkan-cve ambil-cve tracking-cve; do
  tmp="$(mktemp)"
  if [ -n "$script_dir" ] && [ -f "$script_dir/$tool.py" ]; then
    cp "$script_dir/$tool.py" "$tmp"
  else
    curl -fsSL "$BASE_URL/$tool.py" -o "$tmp"
  fi
  install -m 0755 "$tmp" "$DEST_DIR/$tool"
  rm -f "$tmp"
  echo "Terinstall: $DEST_DIR/$tool"
done
echo
echo "Coba satu perintah:"
echo "  tracking-cve inventaris-*.txt"
