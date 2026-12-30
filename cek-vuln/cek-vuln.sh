#!/bin/sh
# cek-vuln: cek apakah server ini terdampak CVE yang diketahui, sekali jalan.
#
#   curl -fsSL https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-vuln/cek-vuln.sh | sudo sh
#   wget -qO-  https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-vuln/cek-vuln.sh | sudo sh
#
# Yang terjadi: unduh script pendamping ke folder sementara, kumpulkan
# inventaris server ini, cocokkan dengan advisory vendor/distro +
# OSV per paket + NVD + KEV, lalu tampilkan ringkasannya.
# Tidak menginstall apa pun dan tidak mengubah konfigurasi server.
# Hasil (inventaris + CSV) disimpan di ./hasil-cek-vuln/ dan tetap
# di server ini; yang keluar hanya nama+versi paket ke OSV dan ID CVE
# ke NVD/OSV untuk enrichment.
#
# Opsi: --out DIR  --max-nvd N (default 0 = cepat, tanpa skor CVSS;
#       --max-nvd 20 menambah CVSS tapi kena rate limit NVD ~2 menit)
#       --max-osv-alias N (default 300 detail OSV; naikkan, mis. 5000,
#       untuk cek penuh, sisanya berstatus affected_unchecked)
# Butuh: python3, curl atau wget, akses internet ke osv.dev,
# nvd.nist.gov, cisa.gov. Jalan sebagai root memberi inventaris
# paling lengkap; tanpa root tetap jalan, sebagian field kosong.

set -eu

BASE="${CEK_VULN_BASE:-https://raw.githubusercontent.com/habibi-source/server-tools/main}"
OUT="hasil-cek-vuln"
MAX_NVD=0
MAX_OSV=0
MAX_OSV_ALIAS=300
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --max-nvd) MAX_NVD="$2"; shift 2 ;;
    --max-osv) MAX_OSV="$2"; shift 2 ;;
    --max-osv-alias) MAX_OSV_ALIAS="$2"; shift 2 ;;
    *) echo "Opsi tidak dikenal: $1" >&2; exit 1 ;;
  esac
done

command -v python3 >/dev/null 2>&1 || {
  echo "python3 tidak ditemukan. Install dulu, mis.:" >&2
  echo "  Debian/Ubuntu: apt install -y python3" >&2
  echo "  RHEL/Alma/Rocky: dnf install -y python3" >&2
  echo "  Alpine: apk add python3" >&2
  exit 1
}
if [ "$(id -u)" != "0" ]; then
  echo "Peringatan: bukan root, inventaris bisa tidak lengkap." >&2
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

unduh() { # unduh <path-di-repo> <tujuan>
  if [ -n "${CEK_VULN_DIR:-}" ]; then
    cp "$CEK_VULN_DIR/$(basename "$1")" "$2"
  elif command -v curl >/dev/null 2>&1; then
    curl -fsSL "$BASE/$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$BASE/$1"
  else
    echo "curl/wget tidak ditemukan." >&2; exit 1
  fi
}

echo "Mengunduh script pendamping..."
unduh cek-inventory/cek-inventory.py "$TMP/cek-inventory.py"
unduh tracking-cve/ambil-cve.py "$TMP/ambil-cve.py"
unduh tracking-cve/cocokkan-cve.py "$TMP/cocokkan-cve.py"
unduh tracking-cve/tracking-cve.py "$TMP/tracking-cve.py"

mkdir -p "$OUT"
cd "$OUT"
echo "Mengumpulkan inventaris server ini..."
python3 "$TMP/cek-inventory.py" </dev/null
echo "Mencocokkan dengan advisory vendor/distro + OSV + NVD + KEV..."
python3 "$TMP/tracking-cve.py" inventaris-*.txt \
  --max-nvd "$MAX_NVD" --max-osv "$MAX_OSV" \
  --max-osv-alias "$MAX_OSV_ALIAS" \
  --cache-dir .cache-ambil-cve </dev/null

python3 - <<'PY'
import csv
from collections import Counter

rows = list(csv.DictReader(open("checklist-cve.csv", encoding="utf-8")))
hitung = Counter(r["status_awal"] for r in rows)
print()
print("=== Ringkasan cek-vuln ===")
for status in ("affected_pending", "affected_no_fix",
               "affected_unchecked",
               "patched_livepatch", "unknown",
               "not_affected", "not_related"):
    if hitung.get(status):
        print(f"  {status}: {hitung[status]}")

import re
BOBOT_SEVERITY = {"critical": 0, "important": 1, "high": 1,
                  "moderate": 2, "medium": 2, "low": 3,
                  "negligible": 4}
def kunci(r):
    # KEV dulu, lalu CVSS, lalu severity distro, lalu CVE terbaru.
    # Tanpa ini 20 teratas isinya CVE tertua (ID terkecil) dan baris
    # high/critical yang lebih baru tidak pernah terlihat.
    try:
        cvss = float(r.get("cvss") or 0)
    except ValueError:
        cvss = 0
    sev = BOBOT_SEVERITY.get((r.get("severity") or "").lower(), 5)
    m = re.match(r"CVE-(\d{4})-(\d+)", r["cve_id"])
    tahun = -int(m.group(1)) if m else 0
    nomor = -int(m.group(2)) if m else 0
    return (0 if r.get("kev") == "yes" else 1, -cvss, sev,
            tahun, nomor, r["cve_id"])

kena = sorted((r for r in rows if r["status_awal"] == "affected_pending"),
               key=kunci)
if kena:
    print(f"\nTerdampak / patch tertunda, {min(len(kena), 20)} teratas "
          f"dari {len(kena)} (KEV, CVSS, severity, lalu terbaru):")
    for r in kena[:20]:
        flag = " KEV!" if r.get("kev") == "yes" else ""
        cvss = f" CVSS {r['cvss']}" if r.get("cvss") else ""
        sev = f" [{r['severity']}]" if r.get("severity") else ""
        print(f"  {r['cve_id']}{sev}  {r['component']} "
              f"{r.get('versi_terdeteksi','')}{cvss}{flag}")
else:
    print("\nTidak ada baris affected_pending dari sumber yang dicek.")
if hitung.get("affected_unchecked"):
    print(f"\n{hitung['affected_unchecked']} baris affected_unchecked: "
          "detail OSV-nya belum dicek karena batas --max-osv-alias, "
          "jadi belum diketahui ada patch-nya atau tidak. Jalankan "
          "ulang dengan --max-osv-alias lebih besar untuk cek penuh.")
print("\nDetail lengkap: checklist-cve.csv + daftar-cve.csv di folder ini.")
print("Catatan: ini triase awal. affected_pending berarti advisory/OSV")
print("menyebut versi terpasang rentan atau patch-nya belum terpasang;")
print("verifikasi backport dan patch aktif sebelum menyimpulkan.")
PY
