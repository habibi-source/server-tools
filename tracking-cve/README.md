# cocokkan-cve + ambil-cve (prototipe lokal)

Sisi kedua sistem tracking CVE: `cek-inventory` mengumpulkan environment
tiap server, `ambil-cve` mengambil daftar CVE dari gabungan sumber, lalu
`cocokkan-cve` mencocokkannya ke inventaris dan menghasilkan checklist
satu baris per pasangan **CVE × server**.

Belum di-push ke repo `server-tools` dan belum diuji ke inventaris asli.

## Sumber CVE (ambil-cve)

- **Vendor/distro (penentu utama)** — dari inventaris sendiri:
  `security_updates_pending` (cache dnf/yum updateinfo, sudah
  memperhitungkan backport) dan CVE yang sudah dipatch KernelCare.
  Baris placeholder seperti `CVE-2026-99999` dilewati.
- **NVD** — enrichment CVSS, tanggal publikasi, referensi. API key
  opsional lewat environment `NVD_API_KEY`; tanpa key rate limit-nya
  ketat, jadi enrichment dibatasi `--max-nvd` per jalan (prioritas KEV
  lalu severity) dan sisanya dilengkapi jalan berikutnya dari cache.
- **OSV** — enrichment ekosistem/paket dan versi perbaikan bila
  rentangnya berupa versi, bukan commit GIT.
- **CISA KEV** — flag prioritas eksploitasi aktif + due date.
- **Manual** — CSV advisory panel/vendor (DirectAdmin, Virtualizor, dll)
  lewat `--manual`, untuk yang tidak ada di sumber di atas.

Raw response tiap sumber disimpan di `.cache-ambil-cve/`; `--offline`
memparse ulang dari cache tanpa akses jaringan.

## Pakai

Satu perintah untuk seluruh pipeline (ambil-cve + cocokkan-cve):

```bash
python3 tracking-cve.py inventaris-*.txt
python3 tracking-cve.py --dir /srv/inventaris --manual advisory-panel.csv
```

Atau satu-satu kalau perlu:

```bash
python3 ambil-cve.py inventaris-*.txt -o daftar-cve.csv
python3 cocokkan-cve.py \
  inventaris-hosting-01.txt inventaris-node-01.txt \
  --cve daftar-cve.csv -o checklist-cve.csv
```

## Otomatisasi yang disarankan

1. Di tiap server: `cek-inventory` jalan dari cron (mis. harian),
   hasilnya dikirim ke satu server pusat internal lewat rsync/SSH
   dengan key terbatas. File inventaris itu sensitif, jangan lewat
   repo publik atau layanan file umum.
2. Di server pusat: cron menjalankan `tracking-cve --dir
   /srv/inventaris` setelah inventaris masuk. Cache NVD/OSV/KEV
   menetap di pusat, jadi enrichment makin lengkap tiap jalan.
3. Checklist hasil dibandingkan dengan jalan sebelumnya; yang
   dilaporkan hanya baris baru/berubah status, terutama yang
   berflag KEV, supaya tidak jadi spam laporan yang sama.


Butuh `python3` saja, tanpa dependensi. File inventaris adalah output
JSON dari collector (nama `inventaris-<hostname>.txt`). Baris vendor
hanya berlaku untuk server asalnya, tidak disebar ke server lain.

## Format daftar CVE

CSV dengan kolom:

```csv
cve_id,component,versi_rentan,severity,kev,advisory
CVE-2026-0000,openssl,"<3.0.8",high,yes,https://...
CVE-2026-0001,nginx,">=1.20,<1.25.0",medium,,
```

`versi_rentan` mendukung `<`, `<=`, `>`, `>=`, `==`, `!=` dan gabungan
koma. Kosongkan kalau rentangnya belum jelas — hasilnya `unknown` untuk
server yang punya komponen itu, bukan ditebak.

Nama `component` dicocokkan tanpa peka huruf besar/kecil dan tanda
baca, dicari di seluruh JSON inventaris: field software/panel maupun
daftar paket (`name`/`version`).

## Status awal di checklist

- `not_related` — komponen tidak ada di inventaris server itu
- `affected_pending` — versi terdeteksi masuk rentang rentan
- `not_affected` — komponen ada, versi di luar rentang rentan
- `unknown` — komponen ada, tapi versi/rentang tidak bisa dinilai
  otomatis, perlu cek manual
- `patched_livepatch` — tercatat sudah dipatch KernelCare, verifikasi
  patch level aktifnya sebelum dinyatakan completed

Kolom `tindakan`, `penanggung_jawab`, `due_date`, `verifikasi`, dan
`catatan` sengaja dikosongkan untuk diisi saat pengerjaan; status akhir
(completed, mitigated, accepted_risk, dst) dicatat di sana / di sistem
tracking, bukan ditimpa script ini.

## Batasan — baca sebelum percaya hasilnya

Ini **triase awal, bukan vonis**:

- Patch distro sering berupa backport tanpa menaikkan versi upstream,
  jadi `affected_pending` wajib dicek ke advisory distro
  (RHSA/USN/DSA) dan patch yang sudah aktif (mis. KernelCare) sebelum
  dinyatakan benar-benar rentan.
- `not_affected` dari perbandingan versi saja belum cukup kalau yang
  membuat rentan adalah konfigurasi, bukan versi.
- Komponen yang tidak tercatat di inventaris akan terbaca
  `not_related` — jadi kelengkapan collector menentukan kualitas
  checklist ini.
- Checklist hanya sebaik snapshot inventaris terakhir; catat tanggal
  snapshot-nya di sistem tracking.
