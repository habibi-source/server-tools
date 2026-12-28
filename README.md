# server-tools

Kumpulan tools kecil untuk administrasi server Linux.
Setiap tool punya folder sendiri, bisa diinstall sekali lalu dipanggil
kapan saja dari terminal.

## Tools

| Tool | Fungsi | Install | Panggil |
|---|---|---|---|
| [cek-sentinel](cek-sentinel/) | Tabel ringkas kesehatan disk dari HDSentinel: Model, S/N, Size, PoT, EstLife, TBW, Health, Perf | `curl -fsSL https://raw.githubusercontent.com/habibi-source/server-tools/main/cek-sentinel/install.sh \| sudo bash` | `sudo cek-sentinel` |

## Struktur repo

```text
server-tools/
├── README.md          <- daftar semua tool (file ini)
└── cek-sentinel/      <- satu folder per tool
    ├── README.md      <- cara pakai tool ini
    ├── install.sh     <- installer: download dependensi + install ke /usr/local/bin
    └── cek-sentinel.sh
```

## Konvensi menambah tool baru

1. Buat folder baru dengan nama tool-nya, mis. `cek-ram/`, `backup-db/`.
2. Isi minimal: script utama + `README.md` (fungsi, cara install, cara pakai).
3. Kalau tool butuh dependensi, tambahkan `install.sh` yang:
   - idempotent (aman dijalankan berulang, tidak download ulang tanpa `--force`),
   - menginstall perintahnya ke `/usr/local/bin/<nama-tool>`,
   - mendownload binary pihak ketiga dari situs resminya, bukan menyimpannya di repo.
4. Tambahkan satu baris di tabel **Tools** di atas.

## Catatan

Repo ini publik supaya installer bisa dipanggil pakai `curl` tanpa token.
Karena itu jangan pernah menyimpan password, token, API key, atau data
pribadi apa pun di repo ini.
