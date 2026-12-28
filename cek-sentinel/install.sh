#!/usr/bin/env bash
# install.sh — Install HDSentinel (resmi) + cek-sentinel sekaligus
#
# Sekali jalan di server baru:
#   curl -fsSL https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-sentinel/install.sh | sudo bash
#
# Setelah itu tinggal:
#   sudo cek-sentinel
#
# Opsi:
#   --force    Download ulang HDSentinel walaupun sudah terinstall
#   --no-run   Install saja, jangan langsung cek disk
#   --help     Bantuan
#
# Environment (opsional, untuk testing / mirror):
#   INSTALL_DIR=/usr/local/bin
#   HDSENTINEL_URL=<url paket HDSentinel>
#   CEK_SENTINEL_REPO_RAW=<base url raw repo>

set -euo pipefail

REPO_RAW="${CEK_SENTINEL_REPO_RAW:-https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-sentinel}"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
FORCE=0
RUN_AFTER=1
DEVICES=()

usage() {
    cat <<'EOF'
Usage:
  curl -fsSL https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-sentinel/install.sh | sudo bash
  sudo ./install.sh [--force] [--no-run] [/dev/sda ...]

Install HDSentinel resmi + cek-sentinel ke /usr/local/bin,
lalu langsung menjalankan cek disk (kecuali --no-run).
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --force)   FORCE=1; shift ;;
        --no-run)  RUN_AFTER=0; shift ;;
        /dev/*)    DEVICES+=("$1"); shift ;;
        *) echo "Error: argumen tidak dikenal: $1" >&2; usage >&2; exit 1 ;;
    esac
done

# --- Butuh root untuk menulis ke INSTALL_DIR ---
if [[ $EUID -ne 0 && ! -w "$INSTALL_DIR" ]]; then
    if [[ -f "$0" ]] && command -v sudo >/dev/null 2>&1; then
        exec sudo -E "$0" "$@"
    fi
    echo "Error: jalankan dengan sudo, contoh:" >&2
    echo "  curl -fsSL $REPO_RAW/install.sh | sudo bash" >&2
    exit 1
fi

mkdir -p "$INSTALL_DIR"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

download() {
    # download <url> <output>
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$2" "$1"
    else
        echo "Error: butuh curl atau wget untuk download." >&2
        exit 1
    fi
}

# --- Pilih paket HDSentinel resmi sesuai arsitektur ---
# URL terverifikasi dari https://www.hdsentinel.com/hard_disk_sentinel_linux.php
hdsentinel_url() {
    if [[ -n "${HDSENTINEL_URL:-}" ]]; then
        printf '%s\n' "$HDSENTINEL_URL"
        return
    fi
    case "$(uname -m)" in
        x86_64|amd64)  echo "https://www.hdsentinel.com/hdslin/hdsentinel-020c-x64.zip" ;;
        i386|i686)     echo "https://www.hdsentinel.com/hdslin/hdsentinel-019b.gz" ;;
        aarch64|arm64) echo "https://www.hdsentinel.com/hdslin/hdsentinel-armv8.zip" ;;
        armv7l|armv7*) echo "https://www.hdsentinel.com/hdslin/hdsentinel-armv7.gz" ;;
        armv6l|armv6*) echo "https://www.hdsentinel.com/hdslin/hdsentinel-020-arm.gz" ;;
        armv5*)        echo "https://www.hdsentinel.com/hdslin/armv5/hdsentinelarm" ;;
        *)
            echo "Error: arsitektur $(uname -m) tidak didukung." >&2
            echo "Download manual dari https://www.hdsentinel.com/hard_disk_sentinel_linux.php" >&2
            exit 1
            ;;
    esac
}

# --- Ekstrak paket berdasarkan magic bytes (zip / gzip / binary mentah) ---
extract_binary() {
    # extract_binary <paket> <output-binary>
    local pkg="$1" out="$2" magic
    magic="$(head -c 4 "$pkg" | od -An -tx1 | tr -d ' \n')"

    case "$magic" in
        504b0304*)  # ZIP
            mkdir -p "$TMP_DIR/extract"
            if command -v unzip >/dev/null 2>&1; then
                unzip -o -q "$pkg" -d "$TMP_DIR/extract"
            elif command -v python3 >/dev/null 2>&1; then
                python3 -m zipfile -e "$pkg" "$TMP_DIR/extract"
            elif command -v busybox >/dev/null 2>&1; then
                busybox unzip -o -q "$pkg" -d "$TMP_DIR/extract"
            else
                echo "Error: butuh unzip atau python3 untuk ekstrak paket HDSentinel." >&2
                exit 1
            fi
            # Ambil file terbesar di hasil ekstrak (binary-nya)
            local biggest
            biggest="$(find "$TMP_DIR/extract" -type f -printf '%s %p\n' 2>/dev/null | sort -nr | head -1 | cut -d' ' -f2-)"
            if [[ -z "$biggest" ]]; then
                # find tanpa -printf (busybox)
                biggest="$(find "$TMP_DIR/extract" -type f | head -1)"
            fi
            [[ -n "$biggest" ]] || { echo "Error: paket HDSentinel kosong." >&2; exit 1; }
            cp "$biggest" "$out"
            ;;
        1f8b*)      # GZIP
            gzip -dc "$pkg" > "$out"
            ;;
        7f454c46*)  # ELF, binary mentah
            cp "$pkg" "$out"
            ;;
        *)
            echo "Error: format paket HDSentinel tidak dikenal (magic: $magic)." >&2
            exit 1
            ;;
    esac
}

# --- 1. Install HDSentinel ---
if [[ -x "$INSTALL_DIR/HDSentinel" && $FORCE -eq 0 ]]; then
    echo "HDSentinel sudah ada di $INSTALL_DIR/HDSentinel (pakai --force untuk download ulang)."
else
    URL="$(hdsentinel_url)"
    echo "Download HDSentinel resmi: $URL"
    download "$URL" "$TMP_DIR/hdsentinel.pkg"
    extract_binary "$TMP_DIR/hdsentinel.pkg" "$TMP_DIR/HDSentinel"
    install -m 0755 "$TMP_DIR/HDSentinel" "$INSTALL_DIR/HDSentinel"
    echo "HDSentinel terinstall: $INSTALL_DIR/HDSentinel"
fi

# --- 2. Install cek-sentinel ---
SCRIPT_DIR=""
if [[ -f "$0" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
fi

if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/cek-sentinel.sh" && -z "${CEK_SENTINEL_REPO_RAW:-}" ]]; then
    cp "$SCRIPT_DIR/cek-sentinel.sh" "$TMP_DIR/cek-sentinel"
else
    echo "Download cek-sentinel: $REPO_RAW/cek-sentinel.sh"
    download "$REPO_RAW/cek-sentinel.sh" "$TMP_DIR/cek-sentinel"
fi

head -1 "$TMP_DIR/cek-sentinel" | grep -q '^#!' || {
    echo "Error: file cek-sentinel yang didownload tidak valid." >&2
    exit 1
}
bash -n "$TMP_DIR/cek-sentinel"
install -m 0755 "$TMP_DIR/cek-sentinel" "$INSTALL_DIR/cek-sentinel"
echo "cek-sentinel terinstall: $INSTALL_DIR/cek-sentinel"

echo
echo "Selesai. Selanjutnya tinggal jalankan: sudo cek-sentinel"

# --- 3. Langsung cek disk ---
if [[ $RUN_AFTER -eq 1 ]]; then
    echo
    HDSENTINEL_BIN="$INSTALL_DIR/HDSentinel" "$INSTALL_DIR/cek-sentinel" "${DEVICES[@]}"
fi
