#!/usr/bin/env bash
# Installer cek-inventory: menginstall perintah ke /usr/local/bin/cek-inventory.
# Idempotent: aman dijalankan berulang. Butuh python3 di server.
set -euo pipefail

RAW_URL="https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-inventory/cek-inventory.py"
DEST="${CEK_INVENTORY_DEST:-/usr/local/bin/cek-inventory}"

if [ "$DEST" = "/usr/local/bin/cek-inventory" ] && [ "$(id -u)" -ne 0 ]; then
  echo "Jalankan dengan sudo: curl -fsSL https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-inventory/install.sh | sudo bash" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 tidak ditemukan, install dulu (apt install python3 / dnf install python3)." >&2
  exit 1
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

# Kalau install.sh dijalankan dari folder repo, pakai file lokal.
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo "")"
if [ -n "$script_dir" ] && [ -f "$script_dir/cek-inventory.py" ]; then
  cp "$script_dir/cek-inventory.py" "$tmp"
else
  curl -fsSL "$RAW_URL" -o "$tmp"
fi

mkdir -p "$(dirname "$DEST")"
install -m 0755 "$tmp" "$DEST"
echo "Terinstall: $DEST"
echo "Coba: sudo cek-inventory"
