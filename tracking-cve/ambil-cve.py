#!/usr/bin/env python3
"""Ambil daftar CVE dari gabungan sumber, hasilkan daftar-cve.csv.

Sumber:
  vendor/distro  dari inventaris server sendiri: security_updates_pending
                 (cache dnf/yum updateinfo) dan CVE yang sudah dipatch
                 KernelCare. Ini penentu utama karena memperhitungkan
                 backport distro.
  NVD            enrichment per CVE: CVSS, tanggal publikasi, referensi.
                 API key opsional lewat environment NVD_API_KEY; tanpa
                 key dibatasi rate limit NVD, jadi ada --max-nvd dan
                 cache, jalankan berulang untuk melengkapi.
  OSV            dua peran: (1) query per paket terpasang menurut
                 ekosistem distro (Debian, Ubuntu, Alpine, AlmaLinux,
                 Rocky) sehingga distro tanpa updateinfo pun tercek;
                 (2) enrichment per CVE: paket dan versi perbaikan
                 bila rentangnya berupa versi (bukan commit GIT).
                 Yang dikirim ke OSV hanya nama+versi paket dan
                 ekosistemnya, bukan isi inventaris lain.
  KEV            katalog CISA Known Exploited Vulnerabilities: flag
                 prioritas + due date, bukan penentu kena/tidak.
  manual         CSV tambahan untuk advisory panel/vendor yang tidak ada
                 di sumber di atas (DirectAdmin, Virtualizor, dll).

Raw response tiap sumber disimpan di folder cache (--cache-dir) supaya
bisa diperiksa dan diparse ulang dengan --offline tanpa menarik lagi.

Contoh:
  python3 ambil-cve.py inventaris-*.txt -o daftar-cve.csv
  python3 ambil-cve.py inventaris-*.txt --manual advisory-panel.csv
  python3 ambil-cve.py --cve-id CVE-2024-6387 --offline
"""

import argparse
import csv
import hashlib
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"
OSV_URL = "https://api.osv.dev/v1/vulns/{}"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
PLACEHOLDER = {"CVE-2026-99999"}

KOLOM = ["cve_id", "server", "component", "versi_rentan", "severity",
         "cvss", "kev", "kev_due_date", "advisory", "sumber",
         "versi_perbaikan", "status_hint", "catatan"]

# Kegagalan sumber KRITIS (penemuan CVE per paket via OSV querybatch dan
# katalog KEV). Kalau ini tidak kosong, hasil tidak lengkap: daftar tetap
# ditulis apa adanya, tapi exit code 2 supaya pipeline berhenti dan hasil
# kosong/parsial tidak terbaca sebagai "server aman". Kegagalan enrichment
# per CVE (detail OSV, NVD) tidak masuk sini: barisnya sudah jujur
# berstatus affected_unchecked / tanpa CVSS.
KEGAGALAN_KRITIS = []


def ambil_json(url, cache_path, offline, headers=None, timeout=60,
               kritis=None):
    """Ambil JSON dengan cache file. Return (data, dari_cache).

    kritis: label sumber kritis, mis. "katalog KEV". Kegagalan ambil
    (termasuk --offline tanpa cache) dicatat ke KEGAGALAN_KRITIS.
    """
    if cache_path and cache_path.exists():
        try:
            return json.loads(cache_path.read_text(encoding="utf-8")), True
        except (OSError, json.JSONDecodeError):
            pass
    if offline:
        if kritis:
            KEGAGALAN_KRITIS.append(
                f"{kritis}: mode --offline dan tidak ada di cache")
        return None, False
    req = urllib.request.Request(
        url, headers={"User-Agent": "ambil-cve/1.0", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            # CVE tidak dikenal sumber ini (mis. OSV): bukan kegagalan,
            # cache hasil kosong supaya tidak ditanya berulang.
            if cache_path:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_text("{}", encoding="utf-8")
            return None, False
        print(f"  gagal ambil {url.split('?')[0]}: {e}", file=sys.stderr)
        if kritis:
            KEGAGALAN_KRITIS.append(f"{kritis}: {e}")
        return None, False
    except (urllib.error.URLError, OSError) as e:
        print(f"  gagal ambil {url.split('?')[0]}: {e}", file=sys.stderr)
        if kritis:
            KEGAGALAN_KRITIS.append(f"{kritis}: {e}")
        return None, False
    if cache_path:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_bytes(raw)
    try:
        return json.loads(raw), False
    except json.JSONDecodeError:
        if kritis:
            KEGAGALAN_KRITIS.append(f"{kritis}: respons bukan JSON valid")
        return None, False


def nama_server(data, path):
    asset = data.get("asset") if isinstance(data, dict) else None
    if isinstance(asset, dict):
        for kunci in ("hostname", "server_id", "host"):
            if asset.get(kunci):
                return str(asset[kunci])
    return Path(path).stem.replace("inventaris-", "")


def paket_dari_nevra(nevra):
    """'alt-php74-7.4.33-95.el9.x86_64' -> ('alt-php74', '7.4.33-95.el9')"""
    s = re.sub(r"\.(x86_64|noarch|i686|aarch64|src)$", "", str(nevra))
    m = re.match(r"^(.+?)-(\d[^-]*-\d[^-]*)$", s)
    if m:
        return m.group(1), m.group(2)
    m = re.match(r"^(.+?)-(\d.*)$", s)
    return (m.group(1), m.group(2)) if m else (s, "")


def baris_dari_inventaris(paths):
    """Sumber vendor/distro: updateinfo dnf/yum + KernelCare."""
    baris, placeholder = [], 0
    for path in paths:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"Lewati {path}: bukan JSON valid ({e})", file=sys.stderr)
            continue
        server = nama_server(data, path)
        pending = data.get("security_updates_pending") or {}
        for item in pending.get("list") or []:
            cve = str(item.get("cve", "")).upper()
            if cve in PLACEHOLDER:
                placeholder += 1
                continue
            if not CVE_RE.fullmatch(cve):
                continue
            komponen, versi_fix = paket_dari_nevra(
                item.get("fixed_package", ""))
            baris.append({
                "cve_id": cve, "server": server, "component": komponen,
                "versi_rentan": "", "severity": item.get("severity", ""),
                "advisory": "", "sumber": pending.get("source") or "updateinfo",
                "versi_perbaikan": item.get("fixed_package", ""),
                "status_hint": "",
                "catatan": f"paket perbaikan {item.get('fixed_package','')} "
                           f"belum terpasang menurut cache updateinfo",
            })
        # CVE yang sudah dipatch KernelCare, dari teks mentah kcarectl.
        kc_text = json.dumps(data.get("kernelcare") or {})
        for cve in sorted(set(m.upper() for m in CVE_RE.findall(kc_text))):
            if cve in PLACEHOLDER:
                continue
            baris.append({
                "cve_id": cve, "server": server, "component": "kernel",
                "versi_rentan": "", "severity": "", "advisory": "",
                "sumber": "kernelcare", "versi_perbaikan": "",
                "status_hint": "patched_kernelcare",
                "catatan": "tercatat sudah dipatch KernelCare di inventaris; "
                           "verifikasi patch level aktif",
            })
    if placeholder:
        print(f"  {placeholder} baris placeholder {sorted(PLACEHOLDER)} "
              f"dilewati, bukan CVE asli", file=sys.stderr)
    return baris


def ekosistem_osv(data):
    """Nama ekosistem OSV dari os-release, atau None bila tidak dikenal.

    CloudLinux/Virtuozzo tidak ada di OSV; untuk mereka sumber vendor
    (updateinfo/KernelCare) yang berlaku. Turunan Debian/Ubuntu tanpa
    ekosistem sendiri (Kali, Mint, dll) memakai ekosistem induk generik
    "Debian"/"Ubuntu" sebagai pendekatan: hasilnya triase, bukan vonis,
    karena versi paket turunan bisa beda dari rilis induknya.
    """
    rel = ((data.get("os") or {}).get("os_release") or {})
    id_ = str(rel.get("ID", "")).strip('"').lower()
    like = str(rel.get("ID_LIKE", "")).strip('"').lower().split()
    ver = str(rel.get("VERSION_ID", "")).strip('"')
    mayor = ver.split(".")[0] if ver else ""
    if id_ == "debian" and ver:
        return f"Debian:{mayor}"
    if id_ == "ubuntu" and ver:
        # Rilis LTS Ubuntu: tahun genap bulan .04
        try:
            tahun, bulan = ver.split(".")[:2]
            lts = int(tahun) % 2 == 0 and bulan == "04"
        except ValueError:
            lts = False
        return f"Ubuntu:{ver}:LTS" if lts else f"Ubuntu:{ver}"
    if id_ == "alpine" and ver:
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    if id_ == "almalinux" and ver:
        return f"AlmaLinux:{mayor}"
    if id_ == "rocky" and ver:
        return f"Rocky Linux:{mayor}"
    if id_ in ("rhel", "centos", "ol", "oracle") and ver:
        # Keluarga RHEL dinilai lewat ekosistem AlmaLinux (build sama).
        return f"AlmaLinux:{mayor}"
    if id_ == "opensuse-tumbleweed":
        return "openSUSE:Tumbleweed"
    if id_ == "opensuse-leap" and ver:
        return f"openSUSE:Leap:{ver}"
    if id_ == "mageia" and ver:
        return f"Mageia:{mayor}"
    if id_ == "azurelinux" and ver:
        return f"Azure Linux:{mayor}"
    if "ubuntu" in like:
        return "Ubuntu"
    if "debian" in like:
        return "Debian"
    if any(x in like for x in ("rhel", "centos")) and ver:
        return f"AlmaLinux:{mayor}"
    return None

def post_json(url, payload, cache_path, offline, timeout=120):
    # Hanya dipakai untuk OSV querybatch, sumber penemuan utama untuk
    # distro tanpa updateinfo: kegagalannya selalu kritis, karena tanpa
    # ini daftar CVE kosong bukan berarti tidak ada yang rentan.
    if cache_path and cache_path.exists():
        try:
            return json.loads(cache_path.read_text(encoding="utf-8")), True
        except (OSError, json.JSONDecodeError):
            pass
    if offline:
        KEGAGALAN_KRITIS.append(
            "OSV querybatch per paket: mode --offline dan tidak ada "
            "di cache")
        return None, False
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"User-Agent": "ambil-cve/1.0",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
    except (urllib.error.URLError, OSError) as e:
        print(f"  gagal POST {url}: {e}", file=sys.stderr)
        KEGAGALAN_KRITIS.append(f"OSV querybatch per paket: {e}")
        return None, False
    if cache_path:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_bytes(raw)
    try:
        return json.loads(raw), False
    except json.JSONDecodeError:
        KEGAGALAN_KRITIS.append(
            "OSV querybatch per paket: respons bukan JSON valid")
        return None, False


def baris_osv_paket(paths, cache_dir, offline, max_detail):
    """Cek tiap paket terpasang ke OSV menurut ekosistem distronya.

    Ini yang membuat distro biasa (Debian/Ubuntu/Alpine/Alma/Rocky)
    bisa dicek tanpa cache updateinfo. Hasilnya baris per CVE x paket
    untuk server itu sendiri, status affected_pending.
    """
    baris = []
    for path in paths:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        ekosistem = ekosistem_osv(data)
        if not ekosistem:
            continue
        server = nama_server(data, path)
        paket_info = data.get("packages") or {}
        manager = paket_info.get("manager")
        queries, pemilik = [], []
        terlihat = set()
        for pkg in paket_info.get("list") or []:
            nama = pkg.get("name") or ""
            versi = pkg.get("version") or ""
            if manager == "dpkg" and pkg.get("source"):
                # OSV Debian/Ubuntu memakai nama source package.
                nama = str(pkg["source"]).split()[0]
            if manager == "rpm":
                versi = re.sub(r"^\d+:", "", versi)  # epoch dibuang
            if not nama or not versi or (nama, versi) in terlihat:
                continue
            terlihat.add((nama, versi))
            queries.append({"package": {"name": nama,
                                         "ecosystem": ekosistem},
                            "version": versi})
            pemilik.append((nama, versi))
        if not queries:
            continue
        print(f"OSV paket: {server} {ekosistem}, {len(queries)} paket",
              file=sys.stderr)
        for awal in range(0, len(queries), 500):
            potong = queries[awal:awal + 500]
            kunci = hashlib.sha256(json.dumps(
                potong, sort_keys=True).encode()).hexdigest()[:16]
            cache_path = (cache_dir / f"osv-paket-{kunci}.json"
                          if cache_dir else None)
            hasil, _ = post_json(OSV_BATCH_URL, {"queries": potong},
                                 cache_path, offline)
            for (nama, versi), res in zip(
                    pemilik[awal:awal + 500],
                    (hasil or {}).get("results") or []):
                for vuln in (res or {}).get("vulns") or []:
                    vid = str(vuln.get("id", "")).upper()
                    catatan = (f"paket {nama} {versi} masuk rentang rentan "
                               f"menurut OSV {ekosistem}")
                    if vid in PLACEHOLDER or not vid:
                        continue
                    baris.append({
                        "cve_id": vid, "server": server, "component": nama,
                        "versi_rentan": versi, "severity": "",
                        "advisory": f"https://osv.dev/vulnerability/{vid}",
                        "sumber": f"osv:{ekosistem}", "versi_perbaikan": "",
                        "status_hint": "affected_osv", "catatan": catatan,
                        "_ekosistem": ekosistem})
    # Detail OSV per ID unik (paralel): alias CVE, severity distro, dan
    # versi perbaikan untuk ekosistem+paket yang cocok. Tanpa detail,
    # baris Ubuntu/Debian yang fix-nya belum ada (deferred/ignored)
    # tidak bisa dibedakan dari patch yang tinggal dipasang.
    def prioritas_detail(vid):
        # CVE terbaru dulu (tahun lalu nomor terbesar). ID advisory
        # non-CVE seperti USN-9214-1 tidak boleh terbaca sebagai
        # "tahun 9214" dan menghabiskan jatah detail; baris USN umumnya
        # duplikat baris CVE untuk paket yang sama, jadi dicek terakhir.
        m = re.match(r"(?:[A-Z]+-)?CVE-(\d{4})-(\d+)", vid)
        if m:
            return (0, -int(m.group(1)), -int(m.group(2)), vid)
        return (1, 0, 0, vid)
    # Detail dibatasi supaya cek sekali jalan tetap cepat; yang terbaru
    # didahulukan. Sisanya ditandai affected_osv_unchecked, BUKAN
    # affected_pending: tanpa detail kita belum tahu ada versi
    # perbaikan atau tidak, jadi tidak boleh dilabeli patch tersedia.
    semua_id = {b["cve_id"] for b in baris}
    perlu = sorted(semua_id, key=prioritas_detail)[:max_detail]
    if len(semua_id) > len(perlu):
        print(f"OSV detail: dicek {len(perlu)} dari {len(semua_id)} ID "
              f"unik (batas --max-osv-alias {max_detail}); sisanya "
              f"berstatus affected_unchecked, naikkan batasnya untuk "
              f"cek penuh", file=sys.stderr)
    detail_map = {}
    if perlu:
        def ambil_detail(vid):
            cache_path = (cache_dir / f"osv-id-{vid}.json"
                          if cache_dir else None)
            detail, _ = ambil_json(OSV_URL.format(vid), cache_path, offline)
            if detail and cache_path and cache_path.exists():
                # Detail OSV mentah besar (semua ekosistem); simpan versi
                # pangkasnya saja supaya cache tidak membengkak ratusan MB.
                pangkas = {k: detail.get(k) for k in
                           ("id", "aliases", "severity")}
                eco_query = {b.get("_ekosistem") for b in baris}
                def relevan(a):
                    eco = str((a.get("package") or {}).get("ecosystem", ""))
                    return any(eco == q or (":" not in str(q)
                                            and eco.startswith(str(q) + ":"))
                               for q in eco_query)
                pangkas["affected"] = [
                    {"package": a.get("package"), "ranges": a.get("ranges")}
                    for a in detail.get("affected") or [] if relevan(a)]
                try:
                    cache_path.write_text(json.dumps(pangkas),
                                          encoding="utf-8")
                except OSError:
                    pass
                detail = pangkas
            return vid, detail
        with ThreadPoolExecutor(max_workers=16) as ex:
            detail_map = dict(ex.map(ambil_detail, perlu))
    for b in baris:
        vid = b["cve_id"]
        detail = detail_map.get(vid)
        # UBUNTU-CVE-2025-1234 -> CVE-2025-1234 tanpa perlu alias.
        m = CVE_RE.search(vid)
        if m and not CVE_RE.fullmatch(vid):
            b["catatan"] += f"; advisory {vid}"
            b["cve_id"] = m.group(0).upper()
        if not detail:
            b["status_hint"] = "affected_osv_unchecked"
            b["catatan"] += ("; detail OSV belum dicek (batas "
                             "--max-osv-alias atau gagal diambil)")
            continue
        alias = [a.upper() for a in detail.get("aliases") or []
                 if CVE_RE.fullmatch(str(a).upper())]
        if alias and not CVE_RE.fullmatch(b["cve_id"]):
            b["catatan"] += f"; advisory {vid}"
            b["cve_id"] = alias[0]
        for sev in detail.get("severity") or []:
            skor = str(sev.get("score", ""))
            if sev.get("type") not in ("CVSS_V2", "CVSS_V3", "CVSS_V4") \
                    and skor and not skor.startswith("CVSS:"):
                b["severity"] = skor
                break
        fixed = []
        for aff in detail.get("affected") or []:
            pkg = aff.get("package") or {}
            eco_detail = str(pkg.get("ecosystem", ""))
            eco_query = str(b.get("_ekosistem", ""))
            if eco_detail != eco_query and not (
                    ":" not in eco_query
                    and eco_detail.startswith(eco_query + ":")):
                continue
            if pkg.get("name") != b["component"]:
                continue
            for rentang in aff.get("ranges") or []:
                for ev in rentang.get("events") or []:
                    if ev.get("fixed"):
                        fixed.append(str(ev["fixed"]))
        if fixed:
            b["versi_perbaikan"] = ";".join(sorted(set(fixed)))
        else:
            # OSV menyebut rentan tapi belum ada versi perbaikan untuk
            # ekosistem ini: deferred/ignored/belum dirilis distro.
            b["status_hint"] = "affected_osv_no_fix"
            b["catatan"] += "; belum ada versi perbaikan di OSV untuk ekosistem ini"
    for b in baris:
        b.pop("_ekosistem", None)
    return baris

def enrichment_nvd(cve, cache_dir, offline, api_key):
    path = cache_dir / f"nvd-{cve}.json" if cache_dir else None
    headers = {"apiKey": api_key} if api_key else None
    data, dari_cache = ambil_json(NVD_URL.format(cve), path, offline, headers)
    if not data or not data.get("vulnerabilities"):
        return {}, dari_cache
    v = data["vulnerabilities"][0].get("cve", {})
    hasil = {"published": v.get("published", "")}
    for kunci in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrik = (v.get("metrics") or {}).get(kunci)
        if metrik:
            d = metrik[0].get("cvssData", {})
            hasil["cvss"] = d.get("baseScore", "")
            hasil["severity_nvd"] = (d.get("baseSeverity")
                                     or metrik[0].get("baseSeverity", ""))
            break
    refs = [r.get("url", "") for r in v.get("references", []) if r.get("url")]
    hasil["advisory"] = refs[0] if refs else f"https://nvd.nist.gov/vuln/detail/{cve}"
    return hasil, dari_cache


def enrichment_osv(cve, cache_dir, offline):
    path = cache_dir / f"osv-{cve}.json" if cache_dir else None
    data, dari_cache = ambil_json(OSV_URL.format(cve), path, offline)
    if not data:
        return {}, dari_cache
    paket, fixed = [], []
    for aff in data.get("affected", []):
        pkg = aff.get("package") or {}
        if pkg.get("name"):
            paket.append(f"{pkg.get('ecosystem','')}:{pkg['name']}")
        for rentang in aff.get("ranges", []):
            if rentang.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue  # rentang GIT isinya commit, bukan versi
            for ev in rentang.get("events", []):
                if ev.get("fixed") and re.match(r"^\d", str(ev["fixed"])):
                    fixed.append(str(ev["fixed"]))
    return {"osv_package": ";".join(sorted(set(paket))),
            "osv_fixed": ";".join(sorted(set(fixed)))}, dari_cache


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("inventaris", nargs="*",
                    help="file inventaris-<hostname>.txt (isi JSON)")
    ap.add_argument("--cve-id", action="append", default=[],
                    help="tambah CVE manual, boleh berulang")
    ap.add_argument("--manual", help="CSV advisory manual/panel, kolom sama "
                                     "seperti output")
    ap.add_argument("--sumber", default="vendor,nvd,osv,kev",
                    help="sumber aktif, pisah koma (default semua)")
    ap.add_argument("--cache-dir", default=".cache-ambil-cve")
    ap.add_argument("--offline", action="store_true",
                    help="hanya pakai cache, jangan akses jaringan")
    ap.add_argument("--max-nvd", type=int, default=100,
                    help="maks CVE yang di-enrich ke NVD per jalan "
                         "(prioritas KEV lalu severity; cache tidak dihitung)")
    ap.add_argument("--max-osv", type=int, default=500,
                    help="maks enrichment OSV per CVE (0 = lewati)")
    ap.add_argument("--max-osv-alias", type=int, default=300,
                    help="maks detail OSV per ID unik untuk alias CVE, "
                         "severity, dan versi perbaikan")
    ap.add_argument("-o", "--output", default="daftar-cve.csv")
    args = ap.parse_args()
    sumber = {s.strip().lower() for s in args.sumber.split(",") if s.strip()}
    cache_dir = Path(args.cache_dir) if args.cache_dir else None

    baris = []
    if "vendor" in sumber and args.inventaris:
        baris += baris_dari_inventaris(args.inventaris)
    if "osv" in sumber and args.inventaris:
        baris += baris_osv_paket(args.inventaris, cache_dir, args.offline,
                                 args.max_osv_alias)
    for cve in args.cve_id:
        cve = cve.strip().upper()
        if CVE_RE.fullmatch(cve) and cve not in PLACEHOLDER:
            baris.append({"cve_id": cve, "server": "", "component": "",
                          "versi_rentan": "", "severity": "", "advisory": "",
                          "sumber": "manual", "versi_perbaikan": "",
                          "status_hint": "", "catatan": ""})
    if args.manual:
        with open(args.manual, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                if (r.get("cve_id") or "").strip():
                    r = {k: (v or "").strip() for k, v in r.items() if k}
                    r["cve_id"] = r["cve_id"].upper()
                    r.setdefault("sumber", "manual")
                    baris.append(r)
    if not baris:
        with open(args.output, "w", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=KOLOM).writeheader()
        print(f"{args.output}: 0 baris")
        if KEGAGALAN_KRITIS:
            # Kosong karena sumbernya gagal dihubungi, bukan karena
            # tidak ada CVE. Gagal keras supaya tidak terbaca aman.
            print("GAGAL: sumber CVE kritis tidak terhubung, hasil "
                  "kosong ini BUKAN bukti server aman:", file=sys.stderr)
            for gagal in KEGAGALAN_KRITIS:
                print(f"  - {gagal}", file=sys.stderr)
            print("Perbaiki koneksi ke sumber di atas lalu jalankan "
                  "ulang.", file=sys.stderr)
            return 2
        print("Tidak ada CVE dari sumber mana pun untuk inventaris ini. "
              "Distro mungkin tidak dikenal OSV dan tidak punya cache "
              "updateinfo; ini bukan bukti server aman.", file=sys.stderr)
        return 0

    # Dedupe persis sama, pertahankan urutan.
    terlihat, unik = set(), []
    for b in baris:
        kunci = tuple(b.get(k, "") for k in
                      ("cve_id", "server", "component", "sumber",
                       "versi_perbaikan"))
        if kunci not in terlihat:
            terlihat.add(kunci)
            unik.append(b)
    baris = unik

    # KEV: flag prioritas untuk semua baris.
    kev_map = {}
    if "kev" in sumber:
        data, _ = ambil_json(KEV_URL, cache_dir / "kev.json" if cache_dir
                             else None, args.offline,
                             kritis="katalog KEV CISA")
        for v in (data or {}).get("vulnerabilities", []):
            kev_map[v.get("cveID", "").upper()] = v
        print(f"KEV: {len(kev_map)} entri katalog", file=sys.stderr)

    # Urutan enrichment: KEV dulu, lalu severity vendor tertinggi.
    bobot = {"critical": 0, "important": 1, "high": 1, "moderate": 2,
             "medium": 2, "low": 3}
    def prioritas(cve):
        sev = min((bobot.get(str(b.get("severity", "")).split("/")[0].lower(), 4)
                   for b in baris if b["cve_id"] == cve), default=4)
        return (0 if cve in kev_map else 1, sev, cve)
    daftar_cve = sorted({b["cve_id"] for b in baris}, key=prioritas)

    api_key = os.environ.get("NVD_API_KEY", "")
    nvd_info, osv_info = {}, {}
    if "nvd" in sumber:
        # Cache selalu dipakai; --max-nvd hanya membatasi ambil baru.
        belum = []
        for cve in daftar_cve:
            info, dari_cache = enrichment_nvd(cve, cache_dir, True, api_key)
            if info:
                nvd_info[cve] = info
            elif not dari_cache:
                belum.append(cve)
        if belum and not args.offline and args.max_nvd > 0:
            ambil = belum[:args.max_nvd]
            if len(belum) > len(ambil):
                print(f"NVD: enrichment {len(ambil)} dari {len(belum)} CVE "
                      f"baru (--max-nvd), sisanya jalan berikutnya dari cache",
                      file=sys.stderr)
            for i, cve in enumerate(ambil):
                if i:
                    time.sleep(0.7 if api_key else 6.5)  # rate limit NVD
                info, _ = enrichment_nvd(cve, cache_dir, False, api_key)
                if info:
                    nvd_info[cve] = info
    if "osv" in sumber:
        # Cache dulu semua, sisanya ambil paralel sampai --max-osv.
        belum = []
        for cve in daftar_cve:
            info, dari_cache = enrichment_osv(cve, cache_dir, True)
            if info:
                osv_info[cve] = info
            elif not dari_cache:
                belum.append(cve)
        if belum and not args.offline and args.max_osv > 0:
            ambil = belum[:args.max_osv]
            if len(belum) > len(ambil):
                print(f"OSV: enrichment {len(ambil)} dari {len(belum)} CVE "
                      f"baru (--max-osv), sisanya jalan berikutnya",
                      file=sys.stderr)
            def enrich(cve):
                return cve, enrichment_osv(cve, cache_dir, False)[0]
            with ThreadPoolExecutor(max_workers=10) as ex:
                for cve, info in ex.map(enrich, ambil):
                    if info:
                        osv_info[cve] = info

    for b in baris:
        cve = b["cve_id"]
        kev = kev_map.get(cve)
        b["kev"] = "yes" if kev else ""
        b["kev_due_date"] = kev.get("dueDate", "") if kev else ""
        nvd = nvd_info.get(cve, {})
        b["cvss"] = nvd.get("cvss", "")
        if not b.get("severity") and nvd.get("severity_nvd"):
            b["severity"] = nvd["severity_nvd"]
        if not b.get("advisory") and nvd.get("advisory"):
            b["advisory"] = nvd["advisory"]
        osv = osv_info.get(cve, {})
        tambahan = []
        if osv.get("osv_package"):
            tambahan.append(f"OSV {osv['osv_package']}")
        if osv.get("osv_fixed"):
            tambahan.append(f"OSV fixed {osv['osv_fixed']}")
        if nvd.get("published"):
            tambahan.append(f"NVD published {nvd['published'][:10]}")
        if tambahan:
            b["catatan"] = "; ".join(
                x for x in [b.get("catatan", ""), *tambahan] if x)

    with open(args.output, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=KOLOM, extrasaction="ignore")
        w.writeheader()
        for b in baris:
            w.writerow({k: b.get(k, "") for k in KOLOM})

    per_sumber = {}
    for b in baris:
        per_sumber[b.get("sumber", "")] = per_sumber.get(b.get("sumber", ""), 0) + 1
    print(f"{args.output}: {len(baris)} baris, "
          f"{len(daftar_cve)} CVE unik, "
          f"{sum(1 for b in baris if b.get('kev'))} baris berflag KEV")
    for s, n in sorted(per_sumber.items()):
        print(f"  {s}: {n}")
    if KEGAGALAN_KRITIS:
        # Ada baris, tapi sebagian sumber kritis gagal: daftar ini
        # parsial (mis. flag KEV kosong semua, atau satu server tidak
        # tercek OSV). Tetap ditulis, tapi exit 2 supaya pipeline
        # berhenti dan tidak menyajikan ringkasan seolah lengkap.
        print("GAGAL SEBAGIAN: sumber CVE kritis tidak terhubung, "
              "daftar di atas TIDAK lengkap:", file=sys.stderr)
        for gagal in KEGAGALAN_KRITIS:
            print(f"  - {gagal}", file=sys.stderr)
        print("Perbaiki koneksi ke sumber di atas lalu jalankan ulang "
              "untuk hasil lengkap.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
