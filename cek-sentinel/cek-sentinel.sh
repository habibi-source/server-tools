#!/usr/bin/env bash
# cek-sentinel.sh — Ringkasan HDSentinel Linux
# Menampilkan: Device, Model, S/N, Size, PoT, EstLife, TBW, Health, Perf
#
# Contoh:
#   sudo ./cek-sentinel.sh
#   sudo ./cek-sentinel.sh /dev/sda /dev/sdb
#   ./cek-sentinel.sh --file /tmp/hds_raw.txt
#   HDSENTINEL_BIN=/opt/HDSentinel sudo -E ./cek-sentinel.sh
#
# Jika binary HDSentinel belum ada, unduh versi Linux dari:
#   https://www.hdsentinel.com/hard_disk_sentinel_linux.php
# lalu letakkan binary-nya di folder yang sama dengan script ini,
# atau di /usr/local/bin/HDSentinel

set -o pipefail

RAW_FILE="${HDS_RAW_FILE:-/tmp/hds_raw.txt}"
INPUT_FILE=""
DEVICES=()

usage() {
    cat <<'EOF'
Usage:
  sudo ./cek-sentinel.sh                 Cek semua disk
  sudo ./cek-sentinel.sh /dev/sda ...    Cek disk tertentu saja
  ./cek-sentinel.sh --file FILE          Parse output HDSentinel yang sudah ada
  ./cek-sentinel.sh -h | --help          Bantuan

Environment:
  HDSENTINEL_BIN=/path/HDSentinel        Lokasi binary HDSentinel
  HDS_RAW_FILE=/tmp/hds_raw.txt          Lokasi simpan output mentah
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --file)
            [[ $# -ge 2 ]] || { echo "Error: --file butuh nama file" >&2; exit 1; }
            INPUT_FILE="$2"
            shift 2
            ;;
        --file=*)
            INPUT_FILE="${1#--file=}"
            shift
            ;;
        /dev/*)
            DEVICES+=("$1")
            shift
            ;;
        *)
            echo "Error: argumen tidak dikenal: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

# --- Parser: ubah output mentah HDSentinel menjadi tabel ringkas ---
parse_hdsentinel() {
    awk '
    function trim(s) {
        gsub(/\r/, "", s)
        sub(/^[ \t]+/, "", s)
        sub(/[ \t]+$/, "", s)
        gsub(/[ \t]+/, " ", s)
        return s
    }
    function value(line,    v) {
        v = line
        sub(/^[^:]*:[ \t]*/, "", v)
        return trim(v)
    }
    function nospace_unit(s) {
        # "763098 MB" -> "763098MB", "194.31 TB" -> "194.31TB", "100 %" -> "100%"
        gsub(/ /, "", s)
        return s
    }
    function short_pot(s,    n, parts, first) {
        # "3 days, 5 hours" -> "3 days"
        # "0 days, 5 hours" -> "5 hours"
        n = split(s, parts, ",")
        first = trim(parts[1])
        if (first ~ /^0 days?$/ && n > 1) return trim(parts[2])
        return first
    }
    function flush() {
        if (device == "") return
        count++
        d[count]  = device
        m[count]  = (model  == "" ? "-" : model)
        sn[count] = (serial == "" ? "-" : serial)
        sz[count] = (size   == "" ? "-" : size)
        pot[count] = (power == "" ? "-" : power)
        est[count] = (life  == "" ? "-" : life)
        tbw[count] = (written == "" ? "-" : written)
        h[count]  = (health == "" ? "-" : health)
        p[count]  = (perf   == "" ? "-" : perf)
    }
    function reset() {
        device = model = serial = size = power = life = written = health = perf = ""
    }
    BEGIN { count = 0; reset() }

    /Device[ \t]+[0-9]+[ \t]*:/ {
        flush(); reset()
        device = value($0)
        next
    }
    /Model ID[ \t]*:/        { model   = value($0); next }
    /Serial No[ \t]*:/       { serial  = value($0); next }
    /(HDD|SSD|Disk) Size[ \t]*:/ { size = nospace_unit(value($0)); next }
    /^Size[ \t]*:/           { size    = nospace_unit(value($0)); next }
    /^Health[ \t]*:/         { health  = nospace_unit(value($0)); next }
    /^Performance[ \t]*:/    { perf    = nospace_unit(value($0)); next }
    /Power on time[ \t]*:/   { power   = short_pot(value($0)); next }
    /Est\. lifetime[ \t]*:/  { life    = value($0); next }
    /Estimated.*[Ll]ifetime[ \t]*:/ { life = value($0); next }
    /Total written[ \t]*:/   { written = nospace_unit(value($0)); next }
    /Total writes[ \t]*:/    { written = nospace_unit(value($0)); next }
    /Lifetime writes[ \t]*:/ { written = nospace_unit(value($0)); next }

    END {
        flush()
        if (count == 0) {
            print "Tidak ada disk yang terdeteksi dari output HDSentinel." > "/dev/stderr"
            exit 1
        }

        # Lebar kolom mengikuti isi terpanjang
        w1 = length("Device"); w2 = length("Model"); w3 = length("S/N")
        w4 = length("Size");   w5 = length("PoT");   w6 = length("EstLife")
        w7 = length("TBW");    w8 = length("Health"); w9 = length("Perf")
        for (i = 1; i <= count; i++) {
            if (length(d[i])   > w1) w1 = length(d[i])
            if (length(m[i])   > w2) w2 = length(m[i])
            if (length(sn[i])  > w3) w3 = length(sn[i])
            if (length(sz[i])  > w4) w4 = length(sz[i])
            if (length(pot[i]) > w5) w5 = length(pot[i])
            if (length(est[i]) > w6) w6 = length(est[i])
            if (length(tbw[i]) > w7) w7 = length(tbw[i])
            if (length(h[i])   > w8) w8 = length(h[i])
            if (length(p[i])   > w9) w9 = length(p[i])
        }

        fmt = "%-" w1 "s  %-" w2 "s  %-" w3 "s  %-" w4 "s  %-" w5 "s  %-" w6 "s  %" w7 "s  %" w8 "s  %" w9 "s\n"
        printf fmt, "Device", "Model", "S/N", "Size", "PoT", "EstLife", "TBW", "Health", "Perf"

        sep1 = sep2 = sep3 = sep4 = sep5 = sep6 = sep7 = sep8 = sep9 = ""
        for (i = 0; i < w1; i++) sep1 = sep1 "-"
        for (i = 0; i < w2; i++) sep2 = sep2 "-"
        for (i = 0; i < w3; i++) sep3 = sep3 "-"
        for (i = 0; i < w4; i++) sep4 = sep4 "-"
        for (i = 0; i < w5; i++) sep5 = sep5 "-"
        for (i = 0; i < w6; i++) sep6 = sep6 "-"
        for (i = 0; i < w7; i++) sep7 = sep7 "-"
        for (i = 0; i < w8; i++) sep8 = sep8 "-"
        for (i = 0; i < w9; i++) sep9 = sep9 "-"
        printf fmt, sep1, sep2, sep3, sep4, sep5, sep6, sep7, sep8, sep9

        for (i = 1; i <= count; i++)
            printf fmt, d[i], m[i], sn[i], sz[i], pot[i], est[i], tbw[i], h[i], p[i]
    }
    '
}

# --- Mode parse file yang sudah ada ---
if [[ -n "$INPUT_FILE" ]]; then
    [[ -r "$INPUT_FILE" ]] || { echo "Error: file tidak bisa dibaca: $INPUT_FILE" >&2; exit 1; }
    parse_hdsentinel < "$INPUT_FILE"
    exit $?
fi

# --- HDSentinel butuh root ---
if [[ $EUID -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        exec sudo -E "$0" "${DEVICES[@]}"
    fi
    echo "Error: jalankan sebagai root (sudo ./cek-sentinel.sh)" >&2
    exit 1
fi

# --- Cari binary HDSentinel ---
find_binary() {
    local script_dir=""
    [[ -f "$0" ]] && script_dir="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
    local candidates=(
        "${HDSENTINEL_BIN:-}"
        "./HDSentinel"
        "./hdsentinel"
        "$script_dir/HDSentinel"
        "$script_dir/hdsentinel"
        "/usr/local/bin/HDSentinel"
        "/usr/local/bin/hdsentinel"
        "/usr/bin/HDSentinel"
        "/usr/bin/hdsentinel"
        "/opt/HDSentinel"
        "$HOME/HDSentinel"
    )
    local c
    for c in "${candidates[@]}"; do
        [[ -n "$c" && -x "$c" ]] && { printf '%s\n' "$c"; return 0; }
    done

    # Nama hasil ekstrak resmi, mis. hdsentinel-020-x64
    local f
    for f in ./hdsentinel-* /usr/local/bin/hdsentinel-* "$HOME"/hdsentinel-*; do
        [[ -x "$f" && -f "$f" ]] && { printf '%s\n' "$f"; return 0; }
    done

    command -v HDSentinel 2>/dev/null || command -v hdsentinel 2>/dev/null
}

BIN="$(find_binary)"
if [[ -z "$BIN" ]]; then
    cat >&2 <<'EOF'
Error: binary HDSentinel tidak ditemukan.

Install sekalian (HDSentinel resmi + cek-sentinel):
  curl -fsSL https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-sentinel/install.sh | sudo bash

Atau unduh manual dari https://www.hdsentinel.com/hard_disk_sentinel_linux.php
lalu tunjuk lokasinya:
  HDSENTINEL_BIN=/path/ke/HDSentinel sudo -E ./cek-sentinel.sh
EOF
    exit 1
fi

# --- Jalankan HDSentinel, simpan raw, tampilkan tabel saja ---
HDS_ARGS=()
if [[ ${#DEVICES[@]} -gt 0 ]]; then
    # -onlydevs /dev/sda,/dev/sdb  (HDSentinel >= 0.20)
    joined="$(IFS=,; echo "${DEVICES[*]}")"
    HDS_ARGS=(-onlydevs "$joined")
fi

echo "Initiating HDSentinel..."
if ! "$BIN" "${HDS_ARGS[@]}" > "$RAW_FILE" 2>&1; then
    echo "Error: HDSentinel gagal dijalankan. Output mentah:" >&2
    cat "$RAW_FILE" >&2
    exit 1
fi

if ! parse_hdsentinel < "$RAW_FILE"; then
    echo "Raw output tersimpan di $RAW_FILE" >&2
    exit 1
fi

echo "Raw HDSentinel output saved to $RAW_FILE for inspection"
