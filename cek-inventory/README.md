# cek-inventory

Kumpulkan environment server (hosting / NAT VPS guest / NAT VPS node /
dedicated) sebagai JSON, untuk bahan sistem tracking CVE/vuln: dari data ini
bisa ditentukan server mana yang terdampak CVE tertentu dan mana yang tidak.

Hanya membaca, tidak mengubah apa pun di server. Butuh `python3`, tanpa
dependensi lain. Jalankan dengan `sudo` supaya daftar port menampilkan
prosesnya dan `sshd -T` terbaca.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-inventory/install.sh | sudo bash
```

## Pakai

Role opsional: kalau kosong ditebak dari stack yang terdeteksi
(Virtualizor -> nat-vps-node, DirectAdmin/CloudLinux -> shared-hosting,
container -> nat-vps-guest) dan ditandai `role_source: auto`; isi
`--role` manual hanya kalau tebakannya salah. Server-id, node induk, dan
lokasi tetap manual karena tidak bisa dideteksi dari dalam server.

```bash
# Shared hosting
sudo cek-inventory --role shared-hosting --server-id hosting-01 \
  --location jakarta

# Guest NAT VPS (kernel ikut node kalau LXC/OpenVZ)
sudo cek-inventory --role nat-vps-guest --server-id nat-123 \
  --node node-jkt-03

# Node NAT VPS / hypervisor
sudo cek-inventory --role nat-vps-node --server-id node-jkt-03 \
  --location jakarta
```

Hasilnya disimpan ke file `inventaris-<hostname>.txt` (isi JSON)
di folder saat ini dengan permission 600; terminal hanya menampilkan path-nya.
Pakai `-o nama.txt` untuk nama sendiri, atau `--stdout` untuk mencetak
JSON ke terminal.

Opsi tambahan: `--deep` (pip/npm global, docker images, isi
`/usr/local/bin` — paket di luar package manager OS), `--check-updates`
(pending update, bisa menyentuh jaringan), `--no-packages`, `--no-ip`,
`--no-security-updates` (lewati daftar patch keamanan tertunda dari cache
dnf; secara default daftar itu disertakan bila cache dnf tersedia).

## Isi JSON

- `asset` — server-id, role, node induk, lokasi, hostname, IP lokal,
  hash machine-id (untuk mengenali server yang sama tanpa menyimpan ID asli)
- `os` — `/etc/os-release` lengkap, kernel release + version, arch, libc,
  init, systemd, waktu boot (untuk tahu kernel lama masih jalan atau tidak)
- `virtualization` — `systemd-detect-virt` (kvm / lxc / openvz / none, dll)
- `hardware` — CPU vendor/model/family/stepping/microcode, status mitigasi
  di `/sys/devices/system/cpu/vulnerabilities/*`, DMI vendor/product/BIOS
  (tanpa serial number)
- `software` — versi web server, PHP default, database, mail, DNS, OpenSSL,
  Docker/containerd/runc, QEMU/libvirt/Proxmox, panel (cPanel/Plesk/
  DirectAdmin); yang tidak terinstall bernilai `null`
- `php_versions` — semua versi PHP yang terinstall (alt-php, ea-php, lsphp),
  bukan hanya default
- `packages` — daftar paket lengkap dari dpkg/rpm/apk/pacman: nama, versi
  penuh termasuk revisi distro, arsitektur, source package. Versi penuh
  penting karena patch distro sering berupa backport tanpa menaikkan versi
  upstream, jadi penilaian CVE harus mencocokkan advisory distro
  (DSA/USN/RHSA), bukan versi upstream saja
- `services_running`, `listening_ports`, `kernel_modules` — permukaan
  serangan: service apa yang jalan dan port apa yang terbuka
- `security` — SELinux/AppArmor, firewall aktif, Secure Boot, konfigurasi
  sshd efektif (subset), sysctl terpilih
- `patch_state` — reboot required + paketnya, livepatch/KernelCare,
  pending update bila `--check-updates`
- `kernelcare` — paket, `kcarectl --info`/`--patch-info`, AUTO_UPDATE;
  kernel efektif bisa lebih baru dari kernel boot
- `cloudlinux` — release, lvectl, status CageFS, Imunify360 agent
- `directadmin` — versi, opsi CustomBuild yang relevan (whitelist),
  plugin + versi/aktif, phpMyAdmin, Roundcube
- `php_versions` / `python_versions` / `nodejs_versions` /
  `ruby_versions` — semua versi interpreter terinstall (termasuk build
  DirectAdmin di `/usr/local/php*/bin/php` dan alt-* CloudLinux), PHP
  beserta daftar ekstensinya
- `web_modules` — modul Apache, configure args nginx
- `security_updates_pending` — dari cache dnf/yum lokal: baris CVE,
  severity, paket versi perbaikan, plus jumlah CVE unik. Baris bukan CVE
  unik dan cache bisa basi, jadi kosong bukan berarti aman
- `virtualizor` — versi panel, stack EMPS (PHP/nginx/MySQL/OpenSSL panel,
  terpisah dari versi OS), daftar template guest
- `guests` — jumlah guest di node (container OpenVZ total/berjalan,
  prlctl, libvirt, proses QEMU) dan jumlah section NAT HAProxy; hanya
  hitungan, tanpa nama/IP guest dan tanpa isi mapping NAT. Di node OpenVZ
  proses QEMU bisa 0 padahal puluhan container jalan, jadi jangan nilai
  node dari QEMU saja
- `software` juga mencakup komponen node: HAProxy, dnsmasq, fail2ban,
  libvirtd, vzctl, prlctl, CRIU, ploop, LVM, qemu-kvm, OpenSSH

Tidak dikumpulkan: password, token, private key, isi file config, serial
hardware, environment variable.

## Peringatan

Output JSON tetap sensitif: hostname, IP, daftar paket, dan port terbuka
adalah peta permukaan serangan. Simpan hanya di sistem internal tracking,
jangan paste ke publik/tiket eksternal.

## Status tracking CVE yang disarankan

Per pasangan CVE × server, bukan hanya Completed / Not related:

- `not_related` — produknya tidak ada di server ini
- `not_affected` — produk ada, tapi versi/konfigurasi tidak rentan
  (wajib isi alasan + bukti versi dari snapshot inventory)
- `affected_pending` — rentan, belum dikerjakan
- `mitigated` — workaround diterapkan, patch belum
- `patched_pending_restart` — patch terinstall tapi service belum restart /
  server belum reboot, versi rentan masih jalan
- `completed` — patch aktif dan sudah diverifikasi
- `accepted_risk` — tidak akan dipatch (mis. EOL), dengan alasan
- `unknown` — belum bisa ditentukan, perlu cek manual

Kolom minimum per baris: CVE ID, severity/CVSS, exploited-in-the-wild (KEV),
komponen, rentang versi rentan, versi terdeteksi, tanggal snapshot,
exposure (internet-facing / lokal), status, tindakan, penanggung jawab,
due date, versi & tanggal patch, cara verifikasi, link advisory, catatan.
