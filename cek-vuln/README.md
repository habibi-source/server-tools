# cek-vuln

Cek apakah server ini terdampak CVE yang diketahui, sekali jalan,
tanpa install apa pun dan tanpa mengubah konfigurasi server.

```bash
curl -fsSL https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-vuln/cek-vuln.sh | sudo sh
# atau
wget -qO- https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-vuln/cek-vuln.sh | sudo sh
```

Yang terjadi di belakang:

1. Script pendamping diunduh ke folder sementara.
2. `cek-inventory` mengumpulkan inventaris server ini (OS, kernel,
   paket terpasang beserta versi persisnya, panel, port, dll).
3. `tracking-cve` mencocokkannya dengan gabungan sumber:
   advisory vendor/distro dari cache updateinfo dnf/yum dan
   KernelCare, OSV per paket menurut ekosistem distro, NVD, dan
   flag KEV CISA.
4. Ringkasan ditampilkan di terminal: jumlah per status dan daftar
   `affected_pending` teratas (KEV dulu, lalu CVSS bila ada).
   Detailnya di `hasil-cek-vuln/checklist-cve.csv` dan
   `hasil-cek-vuln/daftar-cve.csv`.

Distro yang tercek per paket lewat OSV: Debian, Ubuntu, Alpine,
AlmaLinux, Rocky Linux, openSUSE, Mageia, Azure Linux, dan keluarga
RHEL lewat ekosistem AlmaLinux. Turunan Debian/Ubuntu tanpa ekosistem
sendiri seperti Kali dan Mint memakai ekosistem induk generik sebagai
pendekatan, jadi hasilnya triase kasar yang perlu diverifikasi.
CloudLinux dan Virtuozzo tercek lewat advisory vendor (updateinfo/
KernelCare). Status `affected_no_fix` berarti OSV menyebut versi
terpasang rentan tetapi belum ada versi perbaikan untuk ekosistem
itu (deferred/ignored/belum dirilis distro). Panel seperti DirectAdmin/Virtualizor belum punya
sumber advisory otomatis; itu jalur CSV manual di `tracking-cve`.

Privasi: inventaris lengkap tetap di server ini. Yang keluar hanya
nama+versi paket dan ekosistem distro ke OSV, serta ID CVE ke
NVD/OSV untuk enrichment. File hasil di `hasil-cek-vuln/` sensitif,
jangan dibagikan ke publik.

Opsi:

- `--out DIR` folder hasil (default `hasil-cek-vuln`).
- `--max-nvd N` enrichment CVSS dari NVD. Default 0 supaya cepat;
  tanpa API key NVD rate limit-nya ketat, `--max-nvd 20` butuh
  sekitar 2 menit. Cache menetap di folder hasil, jalan berikutnya
  melanjutkan.
- `--max-osv N` enrichment OSV per CVE (default 0).

Butuh python3, curl atau wget, dan akses internet ke osv.dev,
nvd.nist.gov, cisa.gov. Jalan sebagai root memberi inventaris
paling lengkap; tanpa root tetap jalan dengan sebagian field kosong.

Catatan: hasilnya triase awal, bukan vonis. `affected_pending`
berarti advisory/OSV menyebut versi terpasang rentan atau patch-nya
belum terpasang; verifikasi backport distro dan patch yang benar-
benar aktif (kernel reboot, service restart, KernelCare) sebelum
menyimpulkan server aman atau kena.
