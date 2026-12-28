# cek-sentinel

Script ringkas untuk menampilkan hasil [Hard Disk Sentinel Linux](https://www.hdsentinel.com/hard_disk_sentinel_linux.php)
dalam satu tabel: Device, Model, S/N, Size, PoT (Power on Time),
EstLife, TBW (Total Written), Health, dan Perf.

```text
Device    Model          S/N           Size      PoT     EstLife                   TBW  Health  Perf
--------  -------------  ------------  --------  ------  -------------------  --------  ------  ----
/dev/sda  THNSF8800CCSE  98CS10G8TBUT  763098MB  3 days  more than 1000 days  194.31TB    100%  100%
```

TBW diambil langsung dari baris `Total written` output HDSentinel,
tanpa dihitung atau dikonversi ulang.

## Install sekali, panggil kapan saja

Satu perintah ini menginstall HDSentinel resmi (sesuai arsitektur server)
sekalian dengan `cek-sentinel`, lalu langsung mengecek disk:

```bash
curl -fsSL https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-sentinel/install.sh | sudo bash
```

Setelah itu, kapan pun tinggal:

```bash
sudo cek-sentinel
```

Arsitektur yang didukung installer: `x86_64`, `i386/i686`, `aarch64` (ARM64),
`armv7l`, `armv6l` (Raspberry Pi), dan `armv5`. Paket HDSentinel selalu
didownload dari situs resminya, `hdsentinel.com` — binary-nya tidak
disimpan di repo ini.

Kalau tidak nyaman menjalankan script langsung dari internet, download
dulu, periksa isinya, baru jalankan:

```bash
curl -fsSLO https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-sentinel/install.sh
less install.sh
sudo bash install.sh
```

Opsi installer: `--force` untuk download ulang HDSentinel,
`--no-run` untuk install saja tanpa langsung cek disk.

## Pemakaian lain

```bash
sudo cek-sentinel /dev/sda /dev/sdb     # disk tertentu saja
cek-sentinel --file /tmp/hds_raw.txt    # parse output HDSentinel yang sudah ada
cek-sentinel --help
```

Output mentah HDSentinel disimpan ke `/tmp/hds_raw.txt` untuk pemeriksaan.

Kalau binary HDSentinel ada di lokasi lain:

```bash
HDSENTINEL_BIN=/path/ke/HDSentinel sudo -E cek-sentinel
```
