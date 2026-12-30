#!/usr/bin/env python3
"""Cocokkan daftar CVE dengan file inventaris server (JSON).

Hasilnya checklist CSV: satu baris per pasangan CVE x server, dengan
status awal untuk ditriage manual.

Status awal yang dihasilkan:
  not_related       komponen tidak ditemukan di inventaris server itu
  affected_pending  versi terdeteksi masuk rentang rentan
  not_affected      komponen ada, versi di luar rentang rentan
  unknown           komponen ada tapi versi/rentang tidak bisa dinilai
  patched_livepatch tercatat sudah dipatch livepatch (mis. KernelCare),
                    tetap verifikasi patch level aktifnya

PENTING: ini triase awal, bukan vonis. Patch distro sering berupa
backport tanpa menaikkan versi upstream, jadi baris affected_pending
tetap harus dicek ke advisory distro (RHSA/USN/DSA) dan status patch
yang sudah aktif (mis. KernelCare) sebelum dinyatakan benar-benar
rentan. Sebaliknya not_affected dari perbandingan versi saja belum
cukup kalau konfigurasinya yang membuat rentan.
"""

import argparse
import csv
import json
import re
import sys
from pathlib import Path


def versi_tuple(v):
    """Ubah string versi jadi tuple yang bisa dibandingkan.

    '1.2.3-4.el9' -> ((1,'num'), (2,'num'), ...) disederhanakan jadi
    tuple campuran int/str dengan padding di pemanggil.
    """
    if v is None:
        return None
    s = str(v).strip()
    if not s or s.lower() in ("null", "none", "-", "unknown"):
        return None
    # Ambil bagian sebelum epoch/rilis distro yang membingungkan?
    # Tetap sertakan semua token alfanumerik agar revisi ikut terbanding.
    token = re.findall(r"\d+|[a-zA-Z]+", s)
    if not token:
        return None
    return tuple(int(t) if t.isdigit() else t.lower() for t in token)


def banding(a, b):
    """Bandingkan dua tuple versi. Return -1, 0, atau 1."""
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    for x, y in zip(a, b):
        if x == y:
            continue
        # Angka dianggap lebih kecil dari huruf pada posisi yang sama
        # (mis. 1.0 < 1.0a), konsisten untuk triase.
        if isinstance(x, int) and isinstance(y, str):
            return -1
        if isinstance(x, str) and isinstance(y, int):
            return 1
        return -1 if x < y else 1
    return 0


def masuk_rentang(versi, rentang):
    """Cek versi terhadap rentang seperti '<1.2.3' atau '>=1.0,<1.2'.

    Return True/False, atau None kalau rentang/versi tidak bisa dinilai.
    Rentang kosong berarti: komponen ada saja sudah perlu dicek manual.
    """
    v = versi_tuple(versi)
    if v is None:
        return None
    rentang = (rentang or "").strip()
    if not rentang:
        return None
    for bagian in rentang.split(","):
        bagian = bagian.strip()
        m = re.match(r"^(<=|>=|==|!=|<|>|=)?\s*(.+)$", bagian)
        if not m:
            return None
        op, batas = m.group(1) or "==", m.group(2).strip()
        b = versi_tuple(batas)
        if b is None:
            return None
        c = banding(v, b)
        ok = {
            "<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0,
            "==": c == 0, "=": c == 0, "!=": c != 0,
        }[op]
        if not ok:
            return False
    return True


def normal(nama):
    return re.sub(r"[^a-z0-9]+", "", str(nama).lower())


def kumpulkan_komponen(data):
    """Petakan nama komponen (ternormalisasi) -> versi, dari JSON inventaris.

    Menelusuri struktur secara rekursif supaya tidak terikat skema persis:
    - dict dengan kunci nama/version (daftar paket)
    - pasangan kunci->string di dict mana pun (software, panel, dll)
    Nilai pertama yang ditemukan dipertahankan; paket tidak menimpa
    versi software yang lebih spesifik bila sudah ada.
    """
    hasil = {}

    def simpan(nama, versi):
        if nama is None or versi is None:
            return
        kunci = normal(nama)
        if kunci and kunci not in hasil and str(versi).strip():
            hasil[kunci] = str(versi).strip()

    def telusuri(node):
        if isinstance(node, dict):
            nama = node.get("name") or node.get("nama") or node.get("package")
            versi = node.get("version") or node.get("versi")
            if nama and versi:
                simpan(nama, versi)
            sumber_pkg = node.get("source")
            if sumber_pkg and versi:
                # Nama source package (dipakai OSV Debian/Ubuntu).
                simpan(str(sumber_pkg).split()[0], versi)
            for k, v in node.items():
                if isinstance(v, (str, int, float)):
                    # Hanya simpan kalau nilainya tampak seperti versi,
                    # supaya field lain (hostname, role, dll) tidak ikut.
                    if re.search(r"\d+\.\d+", str(v)):
                        simpan(k, v)
                else:
                    telusuri(v)
        elif isinstance(node, list):
            for item in node:
                telusuri(item)

    telusuri(data)
    return hasil


def nama_server(data, path):
    asset = data.get("asset") if isinstance(data, dict) else None
    if isinstance(asset, dict):
        for kunci in ("server_id", "server-id", "hostname", "host"):
            if asset.get(kunci):
                return str(asset[kunci])
    if isinstance(data, dict) and data.get("hostname"):
        return str(data["hostname"])
    return Path(path).stem


def main():
    ap = argparse.ArgumentParser(
        description="Cocokkan daftar CVE (CSV) dengan inventaris server (JSON).")
    ap.add_argument("inventaris", nargs="+",
                    help="file inventaris-<hostname>.txt (isi JSON), boleh banyak")
    ap.add_argument("--cve", required=True,
                    help="CSV daftar CVE: cve_id,component,versi_rentan,"
                         "severity,kev,advisory")
    ap.add_argument("-o", "--output", default="checklist-cve.csv",
                    help="file CSV hasil (default checklist-cve.csv)")
    args = ap.parse_args()

    with open(args.cve, newline="", encoding="utf-8-sig") as f:
        daftar_cve = [r for r in csv.DictReader(f) if (r.get("cve_id") or "").strip()]
    if not daftar_cve:
        print("Daftar CVE kosong, checklist ditulis kosong. "
              "Ini bukan bukti server aman.", file=sys.stderr)

    server = []
    for path in args.inventaris:
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            print(f"Lewati {path}: bukan JSON valid ({e})", file=sys.stderr)
            continue
        server.append((nama_server(data, path), kumpulkan_komponen(data)))
    if not server:
        print("Tidak ada inventaris yang bisa dibaca.", file=sys.stderr)
        return 1

    kolom = ["cve_id", "server", "component", "versi_terdeteksi",
             "versi_rentan", "severity", "cvss", "kev", "kev_due_date",
             "status_awal", "alasan", "sumber", "versi_perbaikan",
             "advisory", "tindakan", "penanggung_jawab", "due_date",
             "verifikasi", "catatan"]
    ringkas = {}
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=kolom)
        w.writeheader()
        for cve in daftar_cve:
            komponen = (cve.get("component") or "").strip()
            rentang = (cve.get("versi_rentan") or "").strip()
            for nama, komponen_server in server:
                # Baris vendor/distro hanya berlaku untuk server asalnya.
                server_baris = (cve.get("server") or "").strip()
                if server_baris and server_baris != nama:
                    continue
                versi = komponen_server.get(normal(komponen))
                sumber = (cve.get("sumber") or "").strip()
                if (cve.get("status_hint") or "").strip() == "patched_kernelcare":
                    status = "patched_livepatch"
                    alasan = ("tercatat sudah dipatch KernelCare; verifikasi "
                              "patch level aktif sebelum completed")
                elif (cve.get("status_hint") or "").strip() == "affected_osv":
                    status = "affected_pending"
                    alasan = ("OSV ekosistem distro menyebut versi terpasang "
                              "rentan dan versi perbaikan tersedia")
                    if not versi:
                        versi = rentang
                elif (cve.get("status_hint") or "").strip() == "affected_osv_unchecked":
                    status = "affected_unchecked"
                    alasan = ("OSV menyebut versi terpasang rentan, tapi "
                              "detailnya belum dicek (batas --max-osv-alias); "
                              "belum diketahui ada versi perbaikan atau tidak")
                    if not versi:
                        versi = rentang
                elif (cve.get("status_hint") or "").strip() == "affected_osv_no_fix":
                    status = "affected_no_fix"
                    alasan = ("OSV menyebut versi terpasang rentan, tapi "
                              "belum ada versi perbaikan untuk ekosistem "
                              "ini (deferred/ignored/belum dirilis)")
                    if not versi:
                        versi = rentang
                elif sumber.endswith("updateinfo") or sumber in ("dnf cache", "yum cache"):
                    # Advisory distro: paket perbaikan belum terpasang di
                    # server ini, ini penentu utama (backport terhitung).
                    status = "affected_pending"
                    alasan = ("advisory distro: paket perbaikan "
                              f"{(cve.get('versi_perbaikan') or '').strip()} "
                              "belum terpasang menurut cache updateinfo")
                elif versi is None:
                    status, alasan = "not_related", "komponen tidak ada di inventaris"
                else:
                    hasil = masuk_rentang(versi, rentang)
                    if hasil is True:
                        status = "affected_pending"
                        alasan = ("versi masuk rentang rentan; cek advisory "
                                  "distro/backport sebelum vonis akhir")
                    elif hasil is False:
                        status = "not_affected"
                        alasan = "versi di luar rentang rentan"
                    else:
                        status = "unknown"
                        alasan = ("komponen ada, versi/rentang tidak bisa "
                                  "dinilai otomatis, cek manual")
                ringkas[status] = ringkas.get(status, 0) + 1
                w.writerow({
                    "cve_id": cve["cve_id"].strip(),
                    "server": nama,
                    "component": komponen,
                    "versi_terdeteksi": versi or "",
                    "versi_rentan": rentang,
                    "severity": (cve.get("severity") or "").strip(),
                    "cvss": (cve.get("cvss") or "").strip(),
                    "kev": (cve.get("kev") or "").strip(),
                    "kev_due_date": (cve.get("kev_due_date") or "").strip(),
                    "status_awal": status,
                    "alasan": alasan,
                    "sumber": sumber,
                    "versi_perbaikan": (cve.get("versi_perbaikan") or "").strip(),
                    "advisory": (cve.get("advisory") or "").strip(),
                    "tindakan": "", "penanggung_jawab": "",
                    "due_date": "", "verifikasi": "", "catatan": "",
                })

    total = sum(ringkas.values())
    print(f"{args.output}: {total} baris "
          f"({len(daftar_cve)} CVE x {len(server)} server)")
    for status in ("affected_pending", "affected_no_fix",
                   "affected_unchecked", "unknown",
                   "patched_livepatch",
                   "not_affected", "not_related"):
        if ringkas.get(status):
            print(f"  {status}: {ringkas[status]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
