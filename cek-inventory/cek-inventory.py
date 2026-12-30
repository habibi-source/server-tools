#!/usr/bin/env python3
"""cek-inventory - kumpulkan environment server untuk tracking CVE/vuln.

Hasilnya disimpan ke file inventaris-<hostname>.txt (isi JSON),
di folder saat ini, atau --output); --stdout untuk mencetak ke terminal.
Hanya membaca, tidak mengubah apa pun di server.
Tidak mengumpulkan password, token, private key, isi config, atau serial
hardware. Output tetap sensitif (hostname, IP lokal, daftar paket dan port
= peta permukaan serangan), simpan di sistem internal saja.

Contoh:
  sudo cek-inventory --role shared-hosting --server-id hosting-01 \
      --location jakarta
  sudo cek-inventory --role nat-vps-guest --server-id nat-123 \
      --node node-jkt-03
  sudo cek-inventory --role nat-vps-node --server-id node-jkt-03 \
      --location jakarta
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess

COLLECTOR_VERSION = "1.2.0"


def run(cmd, timeout=20):
    """Jalankan perintah, kembalikan output gabungan atau None bila gagal."""
    exe = shutil.which(cmd[0]) if "/" not in cmd[0] else (
        cmd[0] if os.access(cmd[0], os.X_OK) else None)
    if not exe:
        return None
    try:
        p = subprocess.run([exe] + cmd[1:], capture_output=True, text=True,
                           timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = (p.stdout or "") + (p.stderr or "")
    out = out.strip()
    return out or None


def first_line(cmd, timeout=20):
    out = run(cmd, timeout)
    return out.splitlines()[0].strip() if out else None


def run_ok(cmd, timeout=20):
    """Seperti run(), tapi None bila exit code bukan 0. Untuk probe yang
    argumennya belum tentu didukung semua versi, supaya teks error tidak
    tersimpan seolah-olah data."""
    exe = shutil.which(cmd[0]) if "/" not in cmd[0] else (
        cmd[0] if os.access(cmd[0], os.X_OK) else None)
    if not exe:
        return None
    try:
        p = subprocess.run([exe] + cmd[1:], capture_output=True, text=True,
                           timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    # Sukses tapi output kosong dikembalikan sebagai "" (bukan None),
    # supaya "tidak ada patch tertunda" beda dari "gagal mengecek".
    return ((p.stdout or "") + (p.stderr or "")).strip()


def first_line_ok(cmd, timeout=20):
    out = run_ok(cmd, timeout)
    return out.splitlines()[0].strip() if out else None


def read_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return None


def parse_os_release():
    data = {}
    raw = read_file("/etc/os-release") or ""
    for line in raw.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip().strip('"')
    return data


def machine_id_hash():
    mid = read_file("/etc/machine-id") or read_file("/var/lib/dbus/machine-id")
    if not mid:
        return None
    return hashlib.sha256(mid.encode()).hexdigest()[:16]


def local_ips():
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(info[4][0])
    except OSError:
        pass
    out = run(["hostname", "-I"])
    if out:
        ips.update(out.split())
    return sorted(ips)


def cpu_info():
    info = {}
    raw = read_file("/proc/cpuinfo") or ""
    keys = {"vendor_id": "vendor", "model name": "model",
            "cpu family": "family", "model": "model_id",
            "stepping": "stepping", "microcode": "microcode",
            "flags": "flags", "Features": "flags"}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        k, v = [s.strip() for s in line.split(":", 1)]
        if k in keys and keys[k] not in info:
            info[keys[k]] = v
    info["cores_logical"] = os.cpu_count()
    vuln = {}
    for path in sorted(glob.glob("/sys/devices/system/cpu/vulnerabilities/*")):
        vuln[os.path.basename(path)] = read_file(path)
    info["vulnerabilities"] = vuln or None
    return info


def dmi_info():
    # Sengaja tanpa *_serial / product_uuid.
    fields = ["sys_vendor", "product_name", "board_vendor", "board_name",
              "bios_vendor", "bios_version", "bios_date"]
    return {f: read_file(f"/sys/class/dmi/id/{f}") for f in fields}


def packages():
    """Daftar paket lengkap: nama, versi penuh (termasuk revisi distro),
    arsitektur, source package. Versi penuh penting karena patch keamanan
    distro sering berupa backport tanpa menaikkan versi upstream."""
    out = run(["dpkg-query", "-W",
               "-f=${Package}\t${Version}\t${Architecture}\t${Source}\n"],
              timeout=60)
    if out:
        pkgs = []
        for line in out.splitlines():
            parts = (line.split("\t") + ["", "", "", ""])[:4]
            # ${Source} kosong berarti source package = nama paketnya.
            pkgs.append({"name": parts[0], "version": parts[1],
                         "arch": parts[2], "source": parts[3] or parts[0]})
        return {"manager": "dpkg", "count": len(pkgs), "list": pkgs}
    out = run(["rpm", "-qa", "--qf",
               "%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"],
              timeout=60)
    if out:
        pkgs = []
        for line in out.splitlines():
            parts = (line.split("\t") + ["", "", "", ""])[:4]
            version = parts[1].replace("(none):", "")
            pkgs.append({"name": parts[0], "version": version,
                         "arch": parts[2], "source": parts[3] or None})
        return {"manager": "rpm", "count": len(pkgs), "list": pkgs}
    out = run(["apk", "info", "-v"], timeout=60)
    if out:
        pkgs = []
        for line in out.splitlines():
            m = re.match(r"(.+)-([0-9][^-]*-r[0-9]+)$", line.strip())
            if m:
                pkgs.append({"name": m.group(1), "version": m.group(2),
                             "arch": None, "source": None})
        return {"manager": "apk", "count": len(pkgs), "list": pkgs}
    out = run(["pacman", "-Q"], timeout=60)
    if out:
        pkgs = []
        for line in out.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                pkgs.append({"name": parts[0], "version": parts[1],
                             "arch": None, "source": None})
        return {"manager": "pacman", "count": len(pkgs), "list": pkgs}
    return {"manager": None, "count": 0, "list": []}


# Perintah versi untuk stack yang umum di hosting / node VPS.
# Yang tidak terinstall hasilnya null, bukan error.
SOFTWARE = {
    "nginx": ["nginx", "-v"],
    "apache": ["apache2", "-v"],
    "httpd": ["httpd", "-v"],
    "litespeed": ["/usr/local/lsws/bin/lshttpd", "-v"],
    "openlitespeed": ["/usr/local/lsws/bin/openlitespeed", "-v"],
    "php_default": ["php", "-v"],
    "mysql": ["mysql", "--version"],
    "mariadb": ["mariadb", "--version"],
    "postgres": ["psql", "--version"],
    "redis": ["redis-server", "--version"],
    "mongodb": ["mongod", "--version"],
    "exim": ["exim", "-bV"],
    "postfix": ["postconf", "-h", "mail_version"],
    "dovecot": ["dovecot", "--version"],
    "bind": ["named", "-v"],
    "powerdns": ["pdns_server", "--version"],
    "openssl": ["openssl", "version"],
    "curl": ["curl", "--version"],
    "python3": ["python3", "--version"],
    "node": ["node", "--version"],
    "docker": ["docker", "--version"],
    "containerd": ["containerd", "--version"],
    "runc": ["runc", "--version"],
    "podman": ["podman", "--version"],
    "qemu": ["qemu-system-x86_64", "--version"],
    "libvirt": ["virsh", "--version"],
    "proxmox_ve": ["pveversion"],
    "lxc": ["lxc", "--version"],
    "cpanel": ["/usr/local/cpanel/cpanel", "-V"],
    "plesk": ["plesk", "version"],
    "directadmin": ["/usr/local/directadmin/directadmin", "version"],
    "pure_ftpd": ["pure-ftpd", "-h"],
    "unit": ["unitd", "--version"],
    "csf": ["csf", "-v"],
    "sudo": ["sudo", "--version"],
    "polkit": ["pkexec", "--version"],
    "bash": ["bash", "--version"],
    "wget": ["wget", "--version"],
    "git": ["git", "--version"],
    "rsync": ["rsync", "--version"],
    "screen": ["screen", "--version"],
    "imagemagick": ["convert", "--version"],
    "ghostscript": ["gs", "--version"],
    "perl": ["perl", "-e", "print $^V"],
    "java": ["java", "-version"],
    "gcc": ["gcc", "--version"],
    "composer": ["composer", "--version"],
    "wp_cli": ["wp", "--version"],
    "iptables": ["iptables", "--version"],
    "nftables": ["nft", "--version"],
    "openssh": ["ssh", "-V"],
    "haproxy": ["haproxy", "-v"],
    "dnsmasq": ["dnsmasq", "--version"],
    "fail2ban": ["fail2ban-client", "--version"],
    "libvirtd": ["libvirtd", "--version"],
    "vzctl": ["vzctl", "--version"],
    "prlctl": ["prlctl", "--version"],
    "criu": ["criu", "--version"],
    "ploop": ["ploop", "--version"],
    "lvm": ["lvm", "version"],
    "qemu_kvm": ["qemu-kvm", "--version"],
    "qemu_kvm_libexec": ["/usr/libexec/qemu-kvm", "--version"],
}

# Probe yang teks error-nya tidak boleh tersimpan sebagai "versi":
# hanya diterima bila exit code 0.
SOFTWARE_OK = {"pure_ftpd", "unit", "csf", "iptables", "nftables",
               "haproxy", "dnsmasq", "fail2ban", "libvirtd", "vzctl",
               "prlctl", "criu", "ploop", "lvm", "qemu_kvm",
               "qemu_kvm_libexec"}

# Semua versi PHP yang terinstall, bukan hanya default. Di shared hosting
# CVE PHP bisa kena di satu versi alt-php saja.
PHP_GLOBS = ["/usr/bin/php[0-9]*", "/usr/local/bin/php[0-9]*",
             "/usr/local/php*/bin/php",  # build DirectAdmin CustomBuild
             "/opt/alt/php*/usr/bin/php",  # CloudLinux alt-php
             "/opt/cpanel/ea-php*/root/usr/bin/php",
             "/usr/local/lsws/lsphp*/bin/php",
             "/usr/local/emps/bin/php",  # stack panel Virtualizor
             "/opt/remi/php*/root/usr/bin/php"]


def php_versions():
    found = {}
    for pattern in PHP_GLOBS:
        for path in sorted(glob.glob(pattern)):
            if os.access(path, os.X_OK) and path not in found:
                modules = run_ok([path, "-m"])
                extensions = None
                if modules:
                    extensions = [ln.strip() for ln in modules.splitlines()
                                  if ln.strip() and not ln.startswith("[")]
                found[path] = {"version": first_line([path, "-v"]),
                               "extensions": extensions}
    return found or None


def runtime_versions(patterns):
    """Semua versi interpreter yang terinstall (alt-python, alt-nodejs,
    alt-ruby di CloudLinux), bukan hanya yang default di PATH."""
    found = {}
    for pattern in patterns:
        for path in sorted(glob.glob(pattern)):
            if os.access(path, os.X_OK) and path not in found \
                    and not path.endswith("-config"):
                found[path] = first_line([path, "--version"])
    return found or None


def web_modules():
    modules = {}
    for name, cmd in [("apache", ["httpd", "-M"]),
                      ("apache2", ["apache2ctl", "-M"])]:
        out = run_ok(cmd)
        if out:
            modules[name] = sorted(
                ln.split()[0] for ln in out.splitlines()
                if ln.split() and "_module" in ln.split()[0])
    out = run_ok(["nginx", "-V"])
    if out:
        modules["nginx_configure"] = out.splitlines()[0] if out else None
    return modules or None


def running_services():
    out = run(["systemctl", "list-units", "--type=service",
               "--state=running", "--no-legend", "--plain"])
    if not out:
        return None
    return sorted(line.split()[0] for line in out.splitlines() if line.split())


def listening_ports():
    """Port listen terstruktur + klasifikasi publik/lokal.
    Publik = bind di luar loopback; belum memperhitungkan firewall."""
    out = run(["ss", "-tulnp"]) or run(["ss", "-tuln"])
    if not out:
        return None
    ports = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local = parts[0], parts[4]
        addr, _, port = local.rpartition(":")
        process = None
        m = re.search(r'users:\(\("([^"]+)"', line)
        if m:
            process = m.group(1)
        is_local = addr in ("127.0.0.1", "[::1]", "::1") \
            or addr.startswith("127.")
        ports.append({"proto": proto, "bind": addr, "port": port,
                      "scope": "lokal" if is_local else "publik",
                      "process": process})
    return ports or None


def sshd_effective():
    keep = {"port", "permitrootlogin", "passwordauthentication",
            "pubkeyauthentication", "kbdinteractiveauthentication",
            "maxauthtries", "allowusers", "allowgroups"}
    out = run(["/usr/sbin/sshd", "-T"]) or run(["sshd", "-T"])
    if not out:
        return None
    result = {}
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in keep:
            result[parts[0].lower()] = parts[1]
    return result or None


def security_posture():
    return {
        "selinux": first_line(["getenforce"]),
        "apparmor_enabled": read_file("/sys/module/apparmor/parameters/enabled"),
        "firewalld": first_line(["systemctl", "is-active", "firewalld"]),
        "ufw": first_line(["systemctl", "is-active", "ufw"]),
        "nftables": first_line(["systemctl", "is-active", "nftables"]),
        "secure_boot": first_line(["mokutil", "--sb-state"]),
        "sshd_effective": sshd_effective(),
        "sysctl": {
            k: read_file("/proc/sys/" + k.replace(".", "/"))
            for k in ["kernel.unprivileged_userns_clone",
                      "kernel.unprivileged_bpf_disabled",
                      "user.max_user_namespaces",
                      "kernel.kptr_restrict",
                      "kernel.dmesg_restrict",
                      "kernel.yama.ptrace_scope",
                      "fs.enforce_symlinksifowner",
                      "fs.protected_symlinks",
                      "fs.protected_hardlinks",
                      "fs.protected_regular",
                      "net.ipv4.ip_forward",
                      "net.ipv6.conf.all.forwarding"]
        },
    }


def patch_state(check_updates):
    state = {
        "reboot_required": os.path.exists("/var/run/reboot-required"),
        "reboot_required_pkgs": (read_file("/var/run/reboot-required.pkgs")
                                 or "").splitlines() or None,
        "livepatch": first_line(["canonical-livepatch", "status"]),
        "kernelcare": first_line(["kcarectl", "--info"]),
        "pending_updates": None,
    }
    if check_updates:
        # Bisa menyentuh jaringan / refresh metadata, jadi opt-in.
        out = run(["apt", "list", "--upgradable"], timeout=120)
        if out:
            state["pending_updates"] = [
                ln for ln in out.splitlines() if "/" in ln and "Listing" not in ln]
        else:
            out = run(["dnf", "-q", "check-update", "--security"], timeout=180)
            state["pending_updates"] = out.splitlines() if out else None
    return state


def deep_inventory():
    """Paket di luar package manager OS: blind spot CVE yang paling umum."""
    deep = {}
    out = run(["pip3", "list", "--format=json"], timeout=60)
    if out:
        try:
            deep["pip3"] = json.loads(out)
        except ValueError:
            deep["pip3"] = None
    out = run(["npm", "ls", "-g", "--depth=0", "--json"], timeout=60)
    if out:
        try:
            deep["npm_global"] = json.loads(out).get("dependencies")
        except ValueError:
            deep["npm_global"] = None
    out = run(["docker", "images", "--format",
               "{{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.CreatedAt}}"], timeout=30)
    deep["docker_images"] = out.splitlines() if out else None
    deep["usr_local_bin"] = sorted(os.listdir("/usr/local/bin")) \
        if os.path.isdir("/usr/local/bin") else None
    return deep


def repo_files():
    repos = []
    for pattern in ["/etc/yum.repos.d/*.repo", "/etc/apt/sources.list.d/*"]:
        repos += [os.path.basename(p) for p in sorted(glob.glob(pattern))]
    return repos or None


def installed_kernels():
    kernels = []
    # vzkernel = kernel OpenVZ/Virtuozzo di node NAT VPS.
    for pkg in ["kernel", "kernel-core", "vzkernel"]:
        out = run_ok(["rpm", "-q", pkg])
        if out:
            kernels += [ln for ln in out.splitlines()
                        if "not installed" not in ln]
    if kernels:
        return sorted(set(kernels))
    out = run_ok(["dpkg-query", "-W", "-f=${Package} ${Version}\n",
                  "linux-image-*"])
    if out:
        return sorted(out.splitlines())
    return None


def kernelcare_info():
    """KernelCare: kernel efektif bisa jauh lebih baru dari kernel boot,
    jadi CVE kernel dinilai dari patch level ini, bukan uname saja."""
    info = {
        "package": first_line_ok(
            ["rpm", "-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n",
             "kernelcare"]),
        "info": run_ok(["kcarectl", "--info"]),
        "patch_info": run_ok(["kcarectl", "--patch-info"]),
        "auto_update": None,
    }
    conf = read_file("/etc/sysconfig/kcare/kcare.conf") or ""
    for line in conf.splitlines():
        if line.strip().upper().startswith("AUTO_UPDATE"):
            info["auto_update"] = line.split("=", 1)[-1].strip()
    if not any(info.values()):
        return None
    return info


def cloudlinux_info():
    info = {
        "release": read_file("/etc/cloudlinux-release"),
        "lvectl": first_line_ok(["lvectl", "--version"]),
        "cagefs_status": run_ok(["cagefsctl", "--cagefs-status"]),
        "imunify360_agent": first_line_ok(["imunify360-agent", "version"]),
    }
    if not any(info.values()):
        return None
    return info


# Opsi CustomBuild yang relevan untuk CVE; whitelist supaya isi config
# lain tidak ikut terkumpul.
CUSTOMBUILD_KEYS = {
    "php1_mode", "webserver", "modsecurity", "modsecurity_ruleset",
    "apache_mpm", "mod_ruid2", "userdir_access", "harden_symlinks_patch",
    "phpmyadmin", "roundcube", "clamav", "exim", "spamd", "dovecot",
    "ftpd", "cloudlinux", "cagefs", "redis", "unit", "mysql", "mariadb",
}


def directadmin_info():
    base = "/usr/local/directadmin"
    if not os.path.isdir(base):
        return None
    options = {}
    raw = read_file(f"{base}/custombuild/options.conf") or ""
    for line in raw.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip()
            if k in CUSTOMBUILD_KEYS or re.match(r"php\d+_release$", k):
                options[k] = v.strip()
    plugins = {}
    for conf in sorted(glob.glob(f"{base}/plugins/*/plugin.conf")):
        data = {}
        for line in (read_file(conf) or "").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k.strip() in ("name", "version", "active", "installed"):
                    data[k.strip()] = v.strip()
        plugins[os.path.basename(os.path.dirname(conf))] = data
    phpmyadmin = [os.path.basename(p) for p in
                  sorted(glob.glob("/var/www/html/phpMyAdmin-*"))]
    roundcube = None
    for path in glob.glob("/var/www/html/roundcubemail/program/include/"
                          "iniset.php"):
        m = re.search(r"RCMAIL_VERSION',\s*'([^']+)'", read_file(path) or "")
        if m:
            roundcube = m.group(1)
    return {"version": first_line([f"{base}/directadmin", "version"]),
            "custombuild_options": options or None,
            "plugins": plugins or None,
            "phpmyadmin_dirs": phpmyadmin or None,
            "roundcube_version": roundcube}


def security_updates():
    """Patch keamanan tertunda dari cache dnf lokal (tanpa jaringan):
    baris CVE -> severity -> paket versi perbaikan. Jumlah baris bukan
    jumlah CVE unik; satu CVE muncul per paket yang terdampak, dan cache
    bisa basi, jadi kosong bukan berarti aman."""
    source = "dnf cache"
    out = run_ok(["dnf", "-q", "--cacheonly", "updateinfo", "list", "cves"],
                 timeout=120)
    if out is None:
        # Node Virtuozzo/OpenVZ 7 masih yum, belum dnf.
        source = "yum cache"
        out = run_ok(["yum", "-q", "--cacheonly", "updateinfo", "list",
                      "cves"], timeout=120)
    if out is None:
        return None
    rows = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0].startswith("CVE-"):
            rows.append({"cve": parts[0], "severity": parts[1],
                         "fixed_package": parts[2]})
    return {"source": source, "rows": len(rows),
            "unique_cve": len({r["cve"] for r in rows}), "list": rows}


def qemu_vm_count():
    count = 0
    for comm in glob.glob("/proc/[0-9]*/comm"):
        name = read_file(comm) or ""
        if name.startswith("qemu"):
            count += 1
    return count


def virtualizor_info():
    """Panel Virtualizor di node NAT VPS + stack EMPS-nya, yang versinya
    terpisah dari OS (PHP/nginx/MySQL/OpenSSL panel bisa beda jauh dari
    paket sistem). Template guest menentukan baseline CVE guest baru."""
    base = "/usr/local/virtualizor"
    emps = "/usr/local/emps/bin"
    if not os.path.isdir(base) and not os.path.isdir(emps):
        return None
    version = None
    for candidate in [f"{base}/version", f"{base}/universal/version"]:
        version = read_file(candidate)
        if version:
            break
    templates = set()
    for pattern in ["/vz/template/cache/*", "/var/virtualizor/templates/*",
                    f"{base}/templates/*", "/home/virtualizor/templates/*"]:
        for path in glob.glob(pattern):
            if os.path.isfile(path):
                templates.add(os.path.basename(path))
    return {
        "version": version,
        "emps_php": first_line([f"{emps}/php", "-v"]),
        "emps_nginx": first_line([f"{emps}/nginx", "-v"]),
        "emps_mysqld": first_line([f"{emps}/mysqld", "--version"]),
        "emps_openssl": first_line([f"{emps}/openssl", "version"]),
        "guest_templates": sorted(templates) or None,
    }


def guest_counts():
    """Jumlah guest di node, hanya hitungan (tanpa nama/IP guest).
    Di node OpenVZ guest-nya container, jadi hitungan proses QEMU saja
    menyesatkan: bisa 0 padahal puluhan container jalan."""
    def count_lines(cmd):
        out = run_ok(cmd, timeout=30)
        if not out:
            return None
        return len([ln for ln in out.splitlines() if ln.strip()])

    haproxy_sections = None
    conf = read_file("/etc/haproxy/haproxy.cfg")
    if conf:
        # Hanya jumlah section NAT forwarding, bukan isi mapping-nya.
        haproxy_sections = {
            kind: len(re.findall(rf"^{kind}\s", conf, re.M))
            for kind in ["frontend", "backend", "listen"]}
    return {
        "qemu_processes": qemu_vm_count(),
        "openvz_containers_total": count_lines(["vzlist", "-a", "-H"]),
        "openvz_containers_running": count_lines(["vzlist", "-H"]),
        "prlctl_guests": count_lines(["prlctl", "list", "-a"]),
        "libvirt_guests": count_lines(["virsh", "list", "--all", "--name"]),
        "haproxy_nat_sections": haproxy_sections,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--role", default=None,
                    help="opsional: shared-hosting | nat-vps-guest | "
                         "nat-vps-node | vps-kvm | dedicated. Kalau "
                         "kosong, ditebak dari stack yang terdeteksi "
                         "(Virtualizor -> nat-vps-node, DirectAdmin/"
                         "CloudLinux -> shared-hosting, container -> "
                         "nat-vps-guest) dan ditandai role_source=auto")
    ap.add_argument("--server-id", default=None,
                    help="ID aset internal kalian, mis. hosting-01")
    ap.add_argument("--node", default=None,
                    help="node induk untuk guest NAT VPS / VPS")
    ap.add_argument("--location", default=None)
    ap.add_argument("-o", "--output", default=None,
                    help="file tujuan (default: "
                         "inventaris-<hostname>.txt)")
    ap.add_argument("--stdout", action="store_true",
                    help="cetak JSON ke terminal, jangan simpan ke file")
    ap.add_argument("--no-packages", action="store_true",
                    help="lewati daftar paket lengkap")
    ap.add_argument("--no-ip", action="store_true",
                    help="jangan sertakan IP lokal")
    ap.add_argument("--check-updates", action="store_true",
                    help="cek pending update (bisa menyentuh jaringan)")
    ap.add_argument("--no-security-updates", action="store_true",
                    help="lewati daftar patch keamanan tertunda dari cache dnf")
    ap.add_argument("--deep", action="store_true",
                    help="sertakan pip/npm global, docker images, /usr/local/bin")
    args = ap.parse_args()

    uname = platform.uname()
    boot_time = None
    stat = read_file("/proc/stat") or ""
    for line in stat.splitlines():
        if line.startswith("btime "):
            boot_time = datetime.datetime.fromtimestamp(
                int(line.split()[1]), datetime.timezone.utc).isoformat()

    data = {
        "collector": {"name": "cek-inventory", "version": COLLECTOR_VERSION},
        "collected_at": datetime.datetime.now(
            datetime.timezone.utc).astimezone().isoformat(),
        "asset": {
            "server_id": args.server_id,
            "role": args.role,
            "role_source": "manual" if args.role else None,
            "node_parent": args.node,
            "location": args.location,
            "hostname": socket.gethostname(),
            "fqdn": socket.getfqdn(),
            "machine_id_sha256_16": machine_id_hash(),
            "local_ips": None if args.no_ip else local_ips(),
        },
        "os": {
            "os_release": parse_os_release(),
            "kernel_release": uname.release,
            "kernel_version": uname.version,
            "arch": uname.machine,
            "libc": first_line(["ldd", "--version"]),
            "init": read_file("/proc/1/comm"),
            "systemd": first_line(["systemd-analyze", "--version"]),
            "boot_time_utc": boot_time,
            "repos": repo_files(),
            "installed_kernels": installed_kernels(),
        },
        "virtualization": {
            "detect_virt": first_line(["systemd-detect-virt"]),
            "detect_virt_verbose": run(["systemd-detect-virt", "-v"]),
            "container": first_line(["systemd-detect-virt", "--container"]),
            "vm": first_line(["systemd-detect-virt", "--vm"]),
            "dockerenv": os.path.exists("/.dockerenv"),
            "containerenv": os.path.exists("/run/.containerenv"),
        },
        "hardware": {"cpu": cpu_info(), "dmi": dmi_info(),
                     "kvm_nested": (
                         read_file("/sys/module/kvm_intel/parameters/nested")
                         or read_file("/sys/module/kvm_amd/parameters/nested")),
                     "qemu_vm_count": qemu_vm_count()},
        "kernelcare": kernelcare_info(),
        "cloudlinux": cloudlinux_info(),
        "directadmin": directadmin_info(),
        "virtualizor": virtualizor_info(),
        "guests": guest_counts(),
        "software": {name: (first_line_ok(cmd) if name in SOFTWARE_OK
                            else first_line(cmd))
                     for name, cmd in SOFTWARE.items()},
        "web_modules": web_modules(),
        "php_versions": php_versions(),
        "python_versions": runtime_versions(
            ["/usr/bin/python2*", "/usr/bin/python3*",
             "/opt/alt/python*/bin/python*"]),
        "nodejs_versions": runtime_versions(
            ["/usr/bin/node", "/opt/alt/alt-nodejs*/root/usr/bin/node"]),
        "ruby_versions": runtime_versions(
            ["/usr/bin/ruby", "/opt/alt/ruby*/bin/ruby"]),
        "packages": ({"manager": None, "count": 0, "list": []}
                     if args.no_packages else packages()),
        "services_running": running_services(),
        "listening_ports": listening_ports(),
        "kernel_modules": sorted(
            line.split()[0] for line in
            (read_file("/proc/modules") or "").splitlines() if line.split())
        or None,
        "security": security_posture(),
        "patch_state": patch_state(args.check_updates),
        "security_updates_pending": (None if args.no_security_updates
                                     else security_updates()),
    }
    if not data["asset"]["role"]:
        # Tebakan hanya dari sinyal kuat; --role manual selalu menang.
        virt = data["virtualization"].get("detect_virt")
        if data.get("virtualizor"):
            tebakan = "nat-vps-node"
        elif data.get("directadmin") or data.get("cloudlinux"):
            tebakan = "shared-hosting"
        elif virt in ("lxc", "lxc-libvirt", "openvz", "docker", "podman",
                      "systemd-nspawn", "container-other"):
            tebakan = "nat-vps-guest"
        elif virt in ("kvm", "qemu", "vmware", "xen", "microsoft",
                      "oracle", "parallels"):
            tebakan = "vps-kvm"
        else:
            tebakan = None
        if tebakan:
            data["asset"]["role"] = tebakan
            data["asset"]["role_source"] = "auto"
    if args.deep:
        data["deep"] = deep_inventory()

    text = json.dumps(data, indent=2, ensure_ascii=False)
    if args.stdout and not args.output:
        print(text)
        return
    output = args.output
    if not output:
        name = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())
        output = f"inventaris-{name}.txt"
    with open(output, "w", encoding="utf-8") as f:
        f.write(text + "\n")
    # Output sensitif (peta permukaan serangan): batasi ke pemilik file.
    os.chmod(output, 0o600)
    print(f"Tersimpan: {os.path.abspath(output)} "
          f"(role: {data['asset']['role']}"
          f"{'/auto' if data['asset']['role_source'] == 'auto' else ''}, "
          f"paket: {data['packages']['count']}, "
          f"virt: {data['virtualization']['detect_virt']})")


if __name__ == "__main__":
    main()
