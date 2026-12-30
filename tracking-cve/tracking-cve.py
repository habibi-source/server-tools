#!/usr/bin/env python3
"""Satu perintah untuk seluruh pipeline tracking CVE.

Menjalankan ambil-cve lalu cocokkan-cve sekaligus:

  tracking-cve inventaris-*.txt
  tracking-cve --dir /srv/inventaris --manual advisory-panel.csv

Hasil di folder saat ini (atau --out-dir):
  daftar-cve.csv     daftar CVE gabungan semua sumber
  checklist-cve.csv  checklist CVE x server

Inventaris tetap dikumpulkan di tiap server dengan cek-inventory;
script ini jalan di satu tempat pusat yang menerima file-file
inventaris-<hostname>.txt itu.
"""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def cari_tool(nama):
    """Cari script pendamping: sebelah file ini, atau perintah terinstall."""
    folder = Path(__file__).resolve().parent
    sebelah = folder / f"{nama}.py"
    if sebelah.exists():
        return [sys.executable, str(sebelah)]
    sebelah_bin = folder / nama  # hasil install.sh, tanpa .py
    if sebelah_bin.exists():
        return [str(sebelah_bin)]
    terinstall = shutil.which(nama)
    if terinstall:
        return [terinstall]
    return None


def jalankan(cmd):
    print(f"$ {' '.join(cmd)}", file=sys.stderr)
    hasil = subprocess.run(cmd)
    return hasil.returncode


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("inventaris", nargs="*",
                    help="file inventaris-<hostname>.txt, boleh banyak")
    ap.add_argument("--dir", help="folder berisi file inventaris-*.txt")
    ap.add_argument("--manual", help="CSV advisory manual/panel")
    ap.add_argument("--out-dir", default=".",
                    help="folder hasil daftar-cve.csv + checklist-cve.csv")
    ap.add_argument("--cache-dir", default=".cache-ambil-cve")
    ap.add_argument("--offline", action="store_true",
                    help="hanya pakai cache sumber CVE, tanpa jaringan")
    ap.add_argument("--max-nvd", type=int, default=100)
    ap.add_argument("--max-osv", type=int, default=500)
    ap.add_argument("--max-osv-alias", type=int, default=300,
                    help="maks detail OSV per ID unik; naikkan untuk cek "
                         "penuh, sisanya berstatus affected_unchecked")
    args = ap.parse_args()

    inventaris = list(args.inventaris)
    if args.dir:
        inventaris += sorted(str(p) for p in
                             Path(args.dir).glob("inventaris-*.txt"))
    if not inventaris:
        print("Tidak ada file inventaris. Beri file inventaris-*.txt "
              "atau --dir foldernya.", file=sys.stderr)
        return 1

    ambil = cari_tool("ambil-cve")
    cocokkan = cari_tool("cocokkan-cve")
    if not ambil or not cocokkan:
        print("ambil-cve/cocokkan-cve tidak ditemukan di sebelah script "
              "ini maupun di PATH.", file=sys.stderr)
        return 1

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    daftar = out / "daftar-cve.csv"
    checklist = out / "checklist-cve.csv"

    cmd = ambil + inventaris + ["-o", str(daftar),
                                "--cache-dir", args.cache_dir,
                                "--max-nvd", str(args.max_nvd),
                                "--max-osv", str(args.max_osv),
                                "--max-osv-alias",
                                str(args.max_osv_alias)]
    if args.manual:
        cmd += ["--manual", args.manual]
    if args.offline:
        cmd.append("--offline")
    rc = jalankan(cmd)
    if rc != 0:
        print("ambil-cve gagal, pipeline berhenti.", file=sys.stderr)
        return rc

    rc = jalankan(cocokkan + inventaris +
                  ["--cve", str(daftar), "-o", str(checklist)])
    if rc != 0:
        print("cocokkan-cve gagal.", file=sys.stderr)
        return rc

    print(f"Selesai: {daftar} + {checklist} "
          f"dari {len(inventaris)} inventaris")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
