#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║                    LINUX PRIVESC CHECKER v2.0                     ║
║         Comprehensive Privilege Escalation Enumeration Tool      ║
╚══════════════════════════════════════════════════════════════════╝
Author: HackerAI
Usage:  python3 linux_privesc_checker.py [--quick] [--output-dir ./reports]
"""

import os
import sys
import stat
import pwd
import grp
import json
import subprocess
import datetime
import hashlib
import platform
import socket
import textwrap
import argparse
from pathlib import Path
from collections import defaultdict

# ──────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────
VERSION = "2.0.0"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
RESET = "\033[0m"
DIM = "\033[2m"

CONFIG = {
    "suid_dirs": ["/usr", "/bin", "/sbin", "/opt", "/home", "/tmp", "/var"],
    "writable_paths_check": True,
    "check_cron_contents": True,
    "check_sensitive_files": True,
    "check_processes": True,
    "check_network": False,
    "check_capabilities": True,
    "check_env_vars": True,
    "gtfobins_lookup": True,
    "max_file_size_bytes": 10 * 1024 * 1024,  # 10MB
}

# Well-known GTFO binaries (SUID/Sudo exploitable)
GTFOBINS = {
    "aa-exec", "ab", "agetty", "alpine", "ansible-playbook", "aoss", "apache2",
    "apt", "apt-get", "ar", "aria2c", "arj", "arp", "as", "ascii-xfr", "ash",
    "aspell", "at", "atom", "awk", "aws", "backintime", "base32", "base64",
    "basenc", "bash", "batch", "bc", "bconsole", "bind", "bioset", "bmaptool",
    "bpftrace", "br", "bsdgzexe", "bsdtar", "bsdiff", "btl", "bug",
    "busybox", "bwrap", "byebug", "bzip2", "cabal", "cadaver", "cal",
    "capsh", "cat", "cc", "chef", "chmod", "choom", "chown", "chroot",
    "chrt", "clamscan", "cmp", "cobc", "comm", "composer", "coqc",
    "cowsay", "cp", "cpio", "cpulimit", "cputool", "crash", "crontab",
    "cryptcat", "csh", "csplit", "csvtool", "ctags", "cty", "cu", "curl",
    "cut", "cvs", "dash", "date", "dd", "debug", "debugfs", "default",
    "dialog", "diff", "dig", "distcc", "dltest", "dmidecode", "dmsetup",
    "dnf", "docker", "docker-compose", "doona", "dosbox", "dpkg",
    "dsmith", "dstat", "dunstify", "easy_install", "ed", "efax",
    "elinks", "elvish", "emacs", "enscript", "env", "eqn", "espeak",
    "ex", "excel", "exec", "exim", "expand", "expect", "expr",
    "factor", "facter", "fail2ban", "faked", "fd", "fdisk", "ffmpeg",
    "fift", "file", "find", "finger", "flex", "flock", "fmt", "fold",
    "fping", "freebsd-update", "ftp", "funzip", "fuseiso", "gawk",
    "gcloud", "gcore", "gdb", "genget", "genisoimage", "gentoo", "ghc",
    "ghci", "gimp", "git", "gksu", "gksudo", "gmic", "gnap", "gnome-calculator",
    "gnome-characters", "gnome-control-center", "gnome-help", "gnome-pty-helper",
    "gnome-screenshot", "gnome-shell", "gnome-terminal", "gnuplot", "go",
    "gobject", "gofmt", "gpasswd", "gpg", "gpicview", "grep", "groff",
    "groupadd", "groupdel", "groupmod", "groups", "grub2", "grub2-set-bootflag",
    "grub2-set-password", "grubby", "gsettings", "gsync", "gtester",
    "gtk-launch", "gzip", "h2", "hd", "head", "hexdump", "hexyl", "highlight",
    "hping3", "iconv", "id", "ifconfig", "iftop", "iif", "imagemagick",
    "impress", "info", "inotifywait", "install", "interdiff", "ionice",
    "ip", "ip6tables", "iptables", "irb", "ispell", "iwconfig", "jjs",
    "join", "journalctl", "jq", "jrunscript", "jtag", "julia", "k3s",
    "k9s", "kadmin", "kismatic", "kmod", "knife", "knotc", "kpod",
    "ksh", "ksu", "ksud", "kubectl", "kustomize", "l4", "last",
    "latex", "lazygit", "ldconfig", "ldd", "less", "lex", "links",
    "links2", "ln", "load", "loadkeys", "logcat", "loginctl", "logger",
    "login", "logrotate", "logsave", "look", "losh", "lp", "lpr",
    "lua", "luac", "lwp-download", "lwp-request", "lxc", "lxc-attach",
    "lxc-execute", "lxc-run", "lxc-unshare", "lxd", "lynx", "lynis",
    "lz4", "lzcat", "lzma", "lzop", "m4", "mac", "mail", "make",
    "makedumpfile", "makeself", "man", "mawk", "mc", "mcookie", "md5sum",
    "mdat", "meld", "mesg", "mig", "minicom", "mkfifo", "mknod", "mktemp",
    "mlr", "mmcli", "mmd5sum", "mmdigest", "mmsum", "mmverify", "mocha",
    "mocp", "modprobe", "more", "mosquitto", "mount", "mount.nfs",
    "mpg123", "mpstat", "msfconsole", "msgattrib", "msgcat", "msgconv",
    "msgfilter", "msgmerge", "msguniq", "msql", "mtr", "multi-gsub",
    "mv", "mysql", "nawk", "nbd-client", "nc", "ncat", "ncftp", "ncl",
    "ndiff", "neofetch", "neomutt", "netcat", "netstat", "newgrp",
    "nfs", "nice", "nl", "nm", "nmap", "node", "nohup", "notify-send",
    "nping", "nroff", "nsenter", "nslookup", "ntpdate", "ntpq", "numfmt",
    "nvme", "nx", "obfsproxy", "oc", "od", "open", "openconnect", "openssl",
    "openvpn", "openvt", "optipng", "oracle", "p7zip", "pack", "packer",
    "pandoc", "parted", "paste", "patch", "path", "pdb", "pdflatex",
    "pdftex", "pdg", "peek", "perf", "perl", "pexec", "pfexec", "pg",
    "php", "pico", "pidstat", "pinfo", "pinky", "pip", "pkg", "pkexec",
    "pkg-config", "pkgutil", "pkgin", "pkgman", "pkgadd", "pkgsrc",
    "pkg_delete", "pkg_info", "pkg_set", "plan9", "play", "player",
    "plink", "pmap", "pmset", "pod2man", "podium", "poetry", "pon",
    "pop", "postcat", "postdrop", "postfix", "postmap", "postqueue",
    "postsuper", "powertop", "pr", "prctl", "prelink", "prime-run",
    "printf", "prlimit", "procmail", "proftpd", "proot", "prune",
    "ps", "ps2pdf", "psftp", "psql", "pssh", "pstree", "puppet",
    "puppet-apply", "pv", "pwck", "pwdx", "py", "pygmentize", "python",
    "python3", "qemu", "qemu-system-x86_64", "qt", "qtcreator", "quota",
    "r", "r2", "radare2", "rake", "ranlib", "rar", "rargs", "raspi-config",
    "rcp", "rcs", "rcsdiff", "rcsfreeze", "rcsmerge", "rdiff", "rdiff-backup",
    "read", "readelf", "readlink", "realpath", "rebase", "recode",
    "red", "redis-cli", "redland-dump", "redland-load", "redland-query",
    "redland-update", "redshift", "reptyr", "resolvconf", "restic",
    "rev", "rlogin", "rm", "rmdir", "rmid", "rndc", "roff", "route",
    "rpcclient", "rpm", "rpm2cpio", "rsh", "rsync", "rtty", "ruby",
    "run", "run0", "runcon", "run-mailcap", "run-parts", "run-parts",
    "runlevel", "runtime", "rvim", "s-nail", "s3cmd", "sadmin", "sag",
    "salt", "salt-call", "salt-cp", "salt-key", "salt-minion", "salt-run",
    "samba", "samdump2", "sar", "sash", "sass", "sassc", "savelog",
    "sb", "sbase", "sbcl", "scala", "scan", "scapy", "scd", "scp",
    "screen", "script", "scrot", "scsh", "sdb", "sdiff", "sed",
    "sendmail", "seq", "setarch", "setfacl", "setfattr", "setkey",
    "setlogcons", "setpwnam", "setsid", "setuid", "setxkbmap", "sfdisk",
    "sftp", "sg", "sh", "sha1sum", "sha224sum", "sha256sum", "sha384sum",
    "sha512sum", "shadow", "shar", "sharesec", "shc", "shd", "shred",
    "shuf", "signify", "size", "skill", "sl", "slabtop", "slattach",
    "slocate", "snap", "snice", "socat", "soelim", "sort", "sos",
    "sosreport", "spark", "speedtest-cli", "spell", "splain", "split",
    "sqlite3", "sqlplus", "sqsh", "ss", "ssh", "ssh-agent", "ssh-keygen",
    "ssh-keyscan", "sshd", "sshow", "sslh", "ssln", "sssd", "sssss",
    "st", "start-stop-daemon", "stat", "stdbuf", "stdbuf", "steghide",
    "stg", "stgit", "strace", "stream", "strings", "strip", "stty",
    "su", "subl", "sudo", "sudoedit", "sudoreplay", "sum", "sv",
    "svn", "svnadmin", "svndump", "svnlook", "svnmucc", "svnrdump",
    "svnserve", "swaks", "swapoff", "swapon", "swift", "symlinks",
    "sync", "sysctl", "systemctl", "systemd", "systemd-analyze",
    "systemd-ask-password", "systemd-cgls", "systemd-cgtop",
    "systemd-escape", "systemd-firstboot", "systemd-halt",
    "systemd-id128", "systemd-inhibit", "systemd-kill",
    "systemd-machined", "systemd-mount", "systemd-notify",
    "systemd-path", "systemd-poweroff", "systemd-reboot",
    "systemd-resolve", "systemd-run", "systemd-socket-activate",
    "systemd-stdout-bridge", "systemd-sysusers", "systemd-tmpfiles",
    "systemd-tty-ask-password-agent", "systemd-umount",
    "syslog-ng", "tac", "tail", "tar", "taskset", "tbl", "tclsh",
    "tcpdump", "tcsh", "tee", "telnet", "terraform", "test",
    "testdisk", "tex", "texi2any", "texindex", "tftp", "thunar",
    "tic", "tidy", "tiger", "time", "timedatectl", "timeout",
    "tip", "tmux", "tnftp", "tnsh", "toe", "top", "tor", "torify",
    "touch", "tput", "tr", "trace-cmd", "traceroute", "traceroute6",
    "troff", "true", "truncate", "ts", "tshark", "tsort", "tss",
    "tty", "ttyplay", "ttyrec", "tune2fs", "tuned", "tunelp",
    "turbo", "turbostat", "tw", "twm", "tx", "type", "typeset",
    "tzconfig", "tzselect", "ufw", "uic", "ul", "umask", "umount",
    "uname", "uncompress", "unexpand", "unicornscan", "unifdef",
    "uniprint", "uniq", "unix2dos", "unix2mac", "unlink", "unlzma",
    "unlzop", "unrar", "unshare", "unshield", "unsquashfs", "unstable",
    "unzip", "up", "update-alternatives", "updatedb", "upnpc",
    "uptime", "url", "usb", "useradd", "userdel", "usermod", "users",
    "ut", "uuidd", "uuidgen", "uv", "v86d", "vacuumdb", "valgrind",
    "vbetool", "vdir", "vi", "view", "viewres", "vigr", "vim",
    "vimdiff", "vipw", "virt-admin", "virt-list", "virt-login-shell",
    "virt-ls", "virt-manager", "virt-qemu", "virt-viewer", "virt-what",
    "visudo", "vmstat", "vn", "vnc", "vncpasswd", "vncserver",
    "volatility", "vorbiscomment", "vpnc", "vst", "vt", "w",
    "w3m", "wall", "watch", "watchdog", "wc", "wget", "whatis",
    "whereis", "which", "whiptail", "who", "whoami", "whois",
    "wireshark", "wm", "wmaker", "wmsetbg", "worker", "wpctl",
    "wpa_cli", "wpa_passphrase", "wpa_supplicant", "write", "ws",
    "x-window-manager", "x11", "xargs", "xauth", "xclip", "xcodel",
    "xcowsay", "xcv", "xdg-open", "xdg-settings", "xdotool",
    "xelatex", "xen", "xenstore", "xenstore-chmod", "xenstore-ls",
    "xenstore-read", "xenstore-rm", "xenstore-watch", "xenstore-write",
    "xetex", "xfd", "xfig", "xfontsel", "xfreerdp", "xfs", "xfs_io",
    "xfs_quota", "xgettext", "xinput", "xl", "xlock", "xlogo",
    "xlsclients", "xlsfonts", "xmore", "xorg", "xprop", "xrandr",
    "xrdb", "xrestop", "xrsh", "xsel", "xsltproc", "xsp", "xterm",
    "xtoolwait", "xtrace", "xvinfo", "xwd", "xwininfo", "xxd",
    "xz", "xzcat", "xzdec", "yacc", "yadm", "yakuake", "yaml2json",
    "yank", "yarn", "yash", "yes", "ykm", "youtube-dl", "zcat",
    "zcmp", "zdiff", "zfgrep", "zforce", "zgrep", "zic", "zip",
    "zipcloak", "zipinfo", "zipnote", "zipsplit", "zmore", "znew",
    "zsh", "zsoelim", "zsync", "zutils",
}

# High-risk capabilities
HIGH_RISK_CAPS = {"cap_setuid+ep", "cap_sys_admin+ep", "cap_dac_override+ep",
                  "cap_dac_read_search+ep", "cap_sys_ptrace+ep", "cap_sys_module+ep",
                  "cap_sys_rawio+ep", "cap_net_admin+ep", "cap_net_raw+ep"}

SENSITIVE_FILES = {
    "/etc/shadow": "Password hashes (potential hash cracking)",
    "/etc/master.passwd": "Password hashes (BSD)",
    "/etc/gshadow": "Group password hashes",
    "/etc/security/opasswd": "Old password hashes",
    "/root/.bash_history": "Root command history",
    "/root/.ssh/id_rsa": "Root SSH private key",
    "/root/.ssh/id_dsa": "Root SSH private key (DSA)",
    "/root/.ssh/authorized_keys": "Root SSH authorized keys",
    "/home/*/.ssh/id_rsa": "User SSH private keys",
    "/home/*/.ssh/id_dsa": "User SSH private keys (DSA)",
    "/home/*/.ssh/authorized_keys": "User SSH authorized keys",
    "/home/*/.bash_history": "User command history files",
    "/home/*/.mysql_history": "MySQL command history (may contain passwords)",
    "/home/*/.nano_history": "Nano editor history",
    "/var/log/auth.log": "Authentication logs (SSH keys, passwords)",
    "/var/log/secure": "Security logs",
    "/var/log/syslog": "System logs",
    "/var/log/messages": "System messages",
    "/etc/sudoers": "Sudo configuration",
    "/etc/exports": "NFS exports configuration",
    "/etc/fstab": "Filesystem table (mount options)",
    "/etc/crontab": "System cron jobs",
    "/etc/cron.allow": "Cron allowlist",
    "/etc/cron.deny": "Cron denylist",
    "/etc/ssh/sshd_config": "SSH server configuration",
    "/etc/ssh/ssh_config": "SSH client configuration",
    "/etc/ld.so.conf": "Library loader configuration",
    "/etc/ld.so.preload": "Library preload configuration",
    "/etc/environment": "System environment variables",
    "/etc/profile": "System profile",
    "/etc/bash.bashrc": "System bashrc",
    "/etc/pam.d/": "PAM configuration directory",
    "/var/spool/cron/crontabs/": "User crontabs",
    "/var/spool/cron/": "Cron spool directory",
    "/proc/config.gz": "Kernel configuration (potential kernel exploits)",
    "/proc/sched_debug": "Scheduler debug",
    "/proc/sys/kernel/core_pattern": "Core dump configuration",
    "/etc/docker/daemon.json": "Docker daemon config",
    "/etc/containerd/config.toml": "Containerd config",
    "/var/lib/docker/": "Docker data (containers, images)",
    "/var/run/docker.sock": "Docker socket (DIND escape)",
    "/run/containerd/containerd.sock": "Containerd socket",
    "/etc/kubernetes/": "Kubernetes configuration",
    "/etc/rancher/": "Rancher configuration",
    "/etc/mtab": "Mounted filesystems",
    "/proc/1/environ": "Environment of PID 1 (init process)",
    "/etc/openvpn/": "OpenVPN configs (may contain keys)",
    "/etc/ipsec.secrets": "IPSec secrets",
    "/etc/ppp/chap-secrets": "PPP secrets",
    "/root/.gnupg/": "Root GPG keys",
    "/home/*/.gnupg/": "User GPG keys",
    "/root/.aws/": "AWS credentials",
    "/home/*/.aws/": "AWS user credentials",
    "/root/.azure/": "Azure credentials",
    "/home/*/.azure/": "Azure user credentials",
    "/root/.gcloud/": "GCP credentials",
    "/home/*/.gcloud/": "GCP user credentials",
    "/root/.config/gcloud/": "GCP config",
    "/home/*/.config/gcloud/": "GCP user config",
    "/root/.kube/config": "Kubernetes kubeconfig",
    "/home/*/.kube/config": "User kubeconfig",
    "/var/lib/kubelet/": "Kubelet data",
    "/var/log/kube-audit/": "Kubernetes audit logs",
    "/tmp/": "World-writable temp (code execution vector)",
    "/dev/shm/": "Shared memory (world-writable, exploitation target)",
    "/var/tmp/": "Persistent world-writable temp",
}

# Dangerous writable dirs (world-writable)
DANGEROUS_WRITABLE_DIRS = ["/tmp", "/dev/shm", "/var/tmp", "/var/crash"]

# Credential patterns to grep in config files
CREDENTIAL_PATTERNS = [
    rb"password\s*[=:]\s*\S+", rb"passwd\s*[=:]\s*\S+",
    rb"pass\s*[=:]\s*\S+", rb"pwd\s*[=:]\s*\S+",
    rb"secret\s*[=:]\s*\S+", rb"token\s*[=:]\s*\S+",
    rb"api[_-]?key\s*[=:]\s*\S+", rb"auth\s*[=:]\s*\S+",
    rb"credentials?\s*[=:]\s*\S+", rb"mysql_pw",
    rb"db_password", rb"db_pass", rb"db_username",
    rb"slave_user", rb"slave_pass",
]

# Weights for risk scoring
RISK_WEIGHTS = {
    "suid_gtfo": 10.0,
    "suid_unknown": 6.0,
    "sgid_gtfo": 9.0,
    "sgid_unknown": 5.0,
    "writable_suid": 9.5,
    "writable_shadow": 10.0,
    "writable_etc_passwd": 9.5,
    "writable_cron_root": 9.0,
    "writable_ssh_authorized": 8.5,
    "writable_ssh_key": 9.0,
    "writable_systemd": 9.0,
    "writable_ld_preload": 9.5,
    "docker_group": 9.0,
    "docker_socket": 9.5,
    "lxd_group": 8.5,
    "container_root": 9.0,
    "capability_high": 8.0,
    "nfs_no_root_squash": 9.0,
    "sudo_exploitable": 8.5,
    "sudo_nopass": 7.0,
    "writable_path": 8.0,
    "cron_writable_script": 8.5,
    "weak_perms_shadow": 10.0,
    "weak_perms_passwd": 7.0,
    "weak_perms_etc": 5.0,
    "history_leak": 4.0,
    "ssh_key_leak": 9.0,
    "cloud_creds_leak": 9.5,
    "password_in_file": 7.5,
    "world_writable_dir": 3.0,
    "kernel_vuln": 9.0,
    "tmux_screen_session": 7.0,
}


# ──────────────────────────────────────────────
# Helper Functions
# ──────────────────────────────────────────────

def c(color, text):
    """Colorize text if output is a terminal."""
    if sys.stdout.isatty():
        return f"{color}{text}{RESET}"
    return text


def run_cmd(cmd, timeout=10):
    """Run a shell command safely and return output."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=timeout, shell=True)
        return r.stdout.strip()
    except subprocess.TimeoutExpired:
        return "[TIMEOUT]"
    except Exception as e:
        return f"[ERROR: {e}]"


def file_mode_to_str(mode):
    """Convert file mode to human readable string."""
    return stat.filemode(mode)


def get_file_info(path):
    """Get detailed file info. Returns dict or None."""
    try:
        s = os.stat(path)
        return {
            "path": path,
            "mode": file_mode_to_str(s.st_mode),
            "uid": s.st_uid,
            "gid": s.st_gid,
            "user": pwd.getpwuid(s.st_uid).pw_name,
            "group": grp.getgrgid(s.st_gid).gr_name,
            "size": s.st_size,
            "mtime": datetime.datetime.fromtimestamp(s.st_mtime).isoformat(),
            "is_suid": bool(s.st_mode & stat.S_ISUID),
            "is_sgid": bool(s.st_mode & stat.S_ISGID),
            "is_world_writable": bool(s.st_mode & stat.S_IWOTH),
            "is_world_readable": bool(s.st_mode & stat.S_IROTH),
            "is_world_executable": bool(s.st_mode & stat.S_IXOTH),
        }
    except (OSError, KeyError):
        return None


def is_writable(path):
    """Check if path is writable by current user."""
    return os.access(path, os.W_OK) if os.path.exists(path) else False


def is_readable(path):
    """Check if path is readable by current user."""
    return os.access(path, os.R_OK) if os.path.exists(path) else False


def get_current_user_info():
    """Return dict of current user info."""
    uid = os.getuid()
    groups = os.getgroups()
    group_names = []
    for g in groups:
        try:
            group_names.append(grp.getgrgid(g).gr_name)
        except KeyError:
            group_names.append(str(g))

    return {
        "uid": uid,
        "username": pwd.getpwuid(uid).pw_name,
        "gid": os.getgid(),
        "groups": groups,
        "group_names": group_names,
        "home": pwd.getpwuid(uid).pw_dir,
        "shell": pwd.getpwuid(uid).pw_shell,
    }


def is_gtfobin(binary_name):
    """Check if binary is a known GTFO bin."""
    return binary_name in GTFOBINS


def calculate_risk_score(findings):
    """Calculate aggregate risk score from findings."""
    score = 0.0
    for finding in findings:
        severity = finding.get("severity", "").lower()
        risk_type = finding.get("risk_type", "")
        weight = RISK_WEIGHTS.get(risk_type, 0)
        if severity == "critical":
            score += weight * 1.0
        elif severity == "high":
            score += weight * 0.8
        elif severity == "medium":
            score += weight * 0.5
        elif severity == "low":
            score += weight * 0.2
        else:
            score += weight * 0.1
    return min(round(score, 1), 100.0)


# ──────────────────────────────────────────────
# Check Modules
# ──────────────────────────────────────────────

def check_suid_sgid():
    """Find all SUID/SGID binaries, identify GTFO bins."""
    findings = []
    results = {"suid": [], "sgid": [], "suid_gtfobins": [], "sgid_gtfobins": []}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[1] SUID / SGID BINARIES')}")
    print(f"{c(CYAN, '═' * 60)}")

    # SUID
    suid_cmd = "find / -type f -perm -4000 2>/dev/null"
    # SGID
    sgid_cmd = "find / -type f -perm -2000 2>/dev/null"

    suid_out = run_cmd(suid_cmd, timeout=30)
    suid_bins = [f.strip() for f in suid_out.splitlines() if f.strip()]

    sgid_out = run_cmd(sgid_cmd, timeout=30)
    sgid_bins = [f.strip() for f in sgid_out.splitlines() if f.strip()]

    print(f"  SUID binaries found: {c(YELLOW, str(len(suid_bins)))}")
    print(f"  SGID binaries found: {c(YELLOW, str(len(sgid_bins)))}")

    for path in suid_bins:
        info = get_file_info(path)
        if info:
            bin_name = os.path.basename(path)
            gtfo = is_gtfobin(bin_name)
            entry = {**info, "gtfobin": gtfo, "type": "SUID"}
            results["suid"].append(entry)
            if gtfo:
                results["suid_gtfobins"].append(entry)
                findings.append({
                    "title": f"SUID GTFO Bin: {path}",
                    "description": f"Known exploitable SUID binary found: {bin_name}",
                    "severity": "Critical",
                    "risk_type": "suid_gtfo",
                    "detail": f"Binary: {path}\nOwner: {info['user']}:{info['group']}\nGTFOBins: https://gtfobins.org/#{bin_name}",
                    "remediation": "Remove SUID bit or restrict access. Check GTFOBins for exploitation techniques."
                })
            else:
                findings.append({
                    "title": f"SUID Binary: {path}",
                    "description": f"Non-standard SUID binary found",
                    "severity": "Medium",
                    "risk_type": "suid_unknown",
                    "detail": f"Binary: {path}\nOwner: {info['user']}:{info['group']}",
                    "remediation": "Verify this binary legitimately needs the SUID bit."
                })

    for path in sgid_bins:
        info = get_file_info(path)
        if info:
            bin_name = os.path.basename(path)
            gtfo = is_gtfobin(bin_name)
            entry = {**info, "gtfobin": gtfo, "type": "SGID"}
            results["sgid"].append(entry)
            if gtfo:
                results["sgid_gtfobins"].append(entry)
                findings.append({
                    "title": f"SGID GTFO Bin: {path}",
                    "description": f"Known exploitable SGID binary found: {bin_name}",
                    "severity": "Critical",
                    "risk_type": "sgid_gtfo",
                    "detail": f"Binary: {path}\nOwner: {info['user']}:{info['group']}",
                    "remediation": "Remove SGID bit or restrict access."
                })
            else:
                findings.append({
                    "title": f"SGID Binary: {path}",
                    "description": f"Non-standard SGID binary found",
                    "severity": "Medium",
                    "risk_type": "sgid_unknown",
                    "detail": f"Binary: {path}\nOwner: {info['user']}:{info['group']}",
                    "remediation": "Verify this binary legitimately needs the SGID bit."
                })

    # Summary
    if results["suid_gtfobins"]:
        print(f"\n  {c(RED, '⚠  CRITICAL SUID GTFO BINS:')}")
        for b in results["suid_gtfobins"]:
            print(f"    {c(RED, '→')} {b['path']} ({b['user']}:{b['group']})")
    if results["sgid_gtfobins"]:
        print(f"\n  {c(RED, '⚠  CRITICAL SGID GTFO BINS:')}")
        for b in results["sgid_gtfobins"]:
            print(f"    {c(RED, '→')} {b['path']} ({b['user']}:{b['group']})")

    return findings, results


def check_writable_files():
    """Find world-writable files and dirs with security relevance."""
    findings = []
    results = {"world_writable_files": [], "world_writable_dirs": [],
               "writable_etc_files": [], "writable_cron": []}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[2] WORLD-WRITABLE FILES & DIRECTORIES')}")
    print(f"{c(CYAN, '═' * 60)}")

    # World-writable files (non-symlink) in key locations
    writable_cmd = "find / -type f -perm -0002 ! -type l 2>/dev/null | head -500"
    writable_dirs_cmd = "find / -type d -perm -0002 ! -type l 2>/dev/null | head -200"

    wfiles = run_cmd(writable_cmd, timeout=30).splitlines()
    wdirs = run_cmd(writable_dirs_cmd, timeout=30).splitlines()

    print(f"  World-writable files (sample): {c(YELLOW, str(len(wfiles)))}")
    print(f"  World-writable directories (sample): {c(YELLOW, str(len(wdirs)))}")

    # Check for writable configs in /etc
    etc_writable = []
    for f in wfiles:
        if f.startswith("/etc/"):
            info = get_file_info(f)
            if info:
                etc_writable.append(info)
                results["writable_etc_files"].append(info)
                # Specific high-risk checks
                basename = os.path.basename(f)
                if basename in ("shadow", "gshadow", "master.passwd"):
                    findings.append({
                        "title": f"World-writable shadow file: {f}",
                        "description": "The password hash file is world-writable! Immediate root access possible.",
                        "severity": "Critical",
                        "risk_type": "writable_shadow",
                        "detail": f"File: {f}\nPermissions: {info['mode']}",
                        "remediation": "chmod 640 /etc/shadow && chown root:shadow /etc/shadow"
                    })
                elif basename == "passwd":
                    findings.append({
                        "title": f"World-writable passwd: {f}",
                        "description": "passwd file is writable - can create root user or modify entries",
                        "severity": "Critical",
                        "risk_type": "writable_etc_passwd",
                        "detail": f"File: {f}\nPermissions: {info['mode']}",
                        "remediation": "chmod 644 /etc/passwd"
                    })
                elif basename == "sudoers":
                    findings.append({
                        "title": f"World-writable sudoers: {f}",
                        "description": "Sudo configuration is writable - can grant any user root access",
                        "severity": "Critical",
                        "risk_type": "writable_etc_passwd",
                        "detail": f"File: {f}",
                        "remediation": "chmod 440 /etc/sudoers"
                    })

    # Check for writable cron files
    cron_paths = ["/etc/crontab", "/etc/cron.d/", "/etc/cron.hourly/",
                  "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/",
                  "/var/spool/cron/crontabs/"]
    for cp in cron_paths:
        if cp.endswith("/"):
            if os.path.isdir(cp) and is_writable(cp):
                results["writable_cron"].append(cp)
                findings.append({
                    "title": f"Writable cron directory: {cp}",
                    "description": "Can drop a cron script to execute as root",
                    "severity": "Critical",
                    "risk_type": "writable_cron_root",
                    "detail": f"Directory: {cp}",
                    "remediation": "Restrict write permissions on cron directories."
                })
        else:
            if os.path.isfile(cp) and is_writable(cp):
                results["writable_cron"].append(cp)
                findings.append({
                    "title": f"Writable cron file: {cp}",
                    "description": "Can modify cron job to execute arbitrary commands as root",
                    "severity": "Critical",
                    "risk_type": "writable_cron_root",
                    "detail": f"File: {cp}",
                    "remediation": "chmod 644 /etc/crontab"
                })

    # Check for writable systemd service files
    systemd_paths = ["/etc/systemd/system/", "/usr/lib/systemd/system/",
                     "/lib/systemd/system/"]
    for sp in systemd_paths:
        if os.path.isdir(sp):
            for root, dirs, files in os.walk(sp):
                for fn in files:
                    if fn.endswith(".service"):
                        fp = os.path.join(root, fn)
                        if is_writable(fp):
                            findings.append({
                                "title": f"Writable systemd service: {fp}",
                                "description": "Can modify service to execute arbitrary commands as root on restart",
                                "severity": "High",
                                "risk_type": "writable_systemd",
                                "detail": f"Service file: {fp}",
                                "remediation": "Restrict permissions on systemd service files."
                            })

    results["world_writable_files"] = wfiles[:100]  # limit
    results["world_writable_dirs"] = wdirs[:50]

    # Highlight dangerous writable dirs
    for dd in DANGEROUS_WRITABLE_DIRS:
        if dd in wdirs:
            print(f"  {c(YELLOW, '→')} Dangerous writable dir present: {dd}")
            findings.append({
                "title": f"World-writable: {dd}",
                "description": f"Dangerous writable directory (race conditions, code execution, symlink attacks)",
                "severity": "Medium",
                "risk_type": "world_writable_dir",
                "detail": f"Directory: {dd}",
                "remediation": "Consider setting sticky bit or restricting permissions."
            })

    if etc_writable:
        print(f"\n  {c(RED, '⚠  Writable files in /etc:')}")
        for e in etc_writable:
            print(f"    {c(RED, '→')} {e['path']} ({e['mode']})")

    return findings, results


def check_writable_path():
    """Check for writable entries in $PATH for hijacking."""
    findings = []
    results = {"writable_path_dirs": [], "path_entries": []}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[3] PATH INJECTION CHECKS')}")
    print(f"{c(CYAN, '═' * 60)}")

    path = os.environ.get("PATH", "")
    paths = path.split(":")
    results["path_entries"] = paths

    writable_paths = []
    for p in paths:
        if p and os.path.isdir(p) and is_writable(p):
            writable_paths.append(p)
            results["writable_path_dirs"].append(p)

    # Check if any writable PATH dir is before secure directories
    secure_dirs = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin",
                   "/usr/bin", "/sbin", "/bin"]
    for wp in writable_paths:
        for i, sd in enumerate(secure_dirs):
            try:
                wp_idx = paths.index(wp)
                sd_idx = paths.index(sd)
                if wp_idx < sd_idx:
                    findings.append({
                        "title": f"Writable PATH dir before secure dir: {wp}",
                        "description": f"Writable directory '{wp}' appears before '{sd}' in PATH. Binary hijacking possible.",
                        "severity": "High",
                        "risk_type": "writable_path",
                        "detail": f"Writable: {wp} (index {wp_idx})\nSecure: {sd} (index {sd_idx})\nFull PATH: {path}",
                        "remediation": "Remove writable directories from PATH or move them after secure directories."
                    })
                    break
            except ValueError:
                continue

        if wp in writable_paths and wp not in [f.get("detail","") for f in findings if f.get("risk_type")=="writable_path"]:
            findings.append({
                "title": f"Writable directory in PATH: {wp}",
                "description": "Can place malicious binary in PATH for hijacking",
                "severity": "Medium",
                "risk_type": "writable_path",
                "detail": f"Directory: {wp}\nPATH: {path}",
                "remediation": "Remove writable directories from PATH."
            })

    if writable_paths:
        print(f"  {c(RED, '⚠  Writable PATH directories:')}")
        for wp in writable_paths:
            print(f"    {c(RED, '→')} {wp}")
    else:
        print(f"  {c(GREEN, '✓')} No writable PATH directories found.")

    return findings, results


def check_cron():
    """Enumerate cron jobs and check for misconfigurations."""
    findings = []
    results = {"crontab": [], "cron_files": [], "cron_dirs": []}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[4] CRON JOB ENUMERATION')}")
    print(f"{c(CYAN, '═' * 60)}")

    # Main crontab
    crontab = run_cmd("cat /etc/crontab 2>/dev/null")
    if crontab and "No such file" not in crontab:
        results["crontab"] = crontab.splitlines()
        print(f"\n  /etc/crontab:")
        for line in crontab.splitlines():
            print(f"    {line}")
    else:
        print(f"  /etc/crontab: {c(YELLOW, 'not found or empty')}")

    # Cron directories
    cron_dirs = ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
                 "/etc/cron.weekly", "/etc/cron.monthly"]
    for cd in cron_dirs:
        if os.path.isdir(cd):
            files = os.listdir(cd)
            results["cron_dirs"].append({cd: files})
            for f in files:
                fp = os.path.join(cd, f)
                info = get_file_info(fp)
                if info:
                    results["cron_files"].append(info)
                    # Check if world-writable
                    if info["is_world_writable"]:
                        findings.append({
                            "title": f"World-writable cron script: {fp}",
                            "description": f"Cron script is writable by anyone",
                            "severity": "Critical",
                            "risk_type": "cron_writable_script",
                            "detail": f"File: {fp}\nOwner: {info['user']}:{info['group']}",
                            "remediation": "chmod 755 or 700 on cron scripts."
                        })
                    # Check if we can write and the script runs as root
                    elif is_writable(fp):
                        # Try to determine the user from the script name or crontab context
                        findings.append({
                            "title": f"Writable cron script: {fp}",
                            "description": f"You can modify this cron script",
                            "severity": "High",
                            "risk_type": "cron_writable_script",
                            "detail": f"File: {fp}\nPermissions: {info['mode']}",
                            "remediation": "Restrict write permissions."
                        })

            print(f"\n  {cd} ({len(files)} files):")
            for f in files:
                fp = os.path.join(cd, f)
                writable_mark = c(RED, " [WRITABLE]") if is_writable(fp) else ""
                print(f"    {f}{writable_mark}")

    # User crontabs
    user_cron_dir = "/var/spool/cron/crontabs"
    if os.path.isdir(user_cron_dir):
        users = os.listdir(user_cron_dir)
        print(f"\n  User crontabs ({user_cron_dir}):")
        for u in users:
            fp = os.path.join(user_cron_dir, u)
            if os.path.isfile(fp):
                writable_mark = c(RED, " [WRITABLE]") if is_writable(fp) else ""
                print(f"    {u}{writable_mark}")

    # User cron jobs via crontab -l
    cron_l = run_cmd("crontab -l 2>/dev/null")
    if cron_l and "no crontab" not in cron_l.lower() and "No such file" not in cron_l:
        print(f"\n  Current user crontab:")
        for line in cron_l.splitlines():
            print(f"    {line}")

    return findings, results


def check_docker_lxc():
    """Check for containerization and potential escapes."""
    findings = []
    results = {}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[5] CONTAINER / VIRTUALIZATION DETECTION')}")
    print(f"{c(CYAN, '═' * 60)}")

    # Docker checks
    docker_sock = "/var/run/docker.sock"
    docker_installed = run_cmd("which docker 2>/dev/null")
    in_docker = os.path.isfile("/.dockerenv")
    lxd_installed = run_cmd("which lxc 2>/dev/null")

    results["in_docker"] = in_docker
    results["docker_installed"] = bool(docker_installed)
    results["lxd_installed"] = bool(lxd_installed)

    if in_docker:
        print(f"  {c(YELLOW, '⚠  Running INSIDE a Docker container')}")
        findings.append({
            "title": "Running inside Docker container",
            "description": "Potential container escape vectors exist",
            "severity": "Medium",
            "risk_type": "container_root",
            "detail": "Check for --privileged mode, mounted docker socket, capabilities,seccomp profiles.",
            "remediation": "Harden container with minimal capabilities, no privileged mode."
        })

    if docker_installed:
        print(f"  Docker CLI: {c(GREEN, 'Installed')}")
        # Check if user is in docker group
        user_info = get_current_user_info()
        if "docker" in user_info["group_names"]:
            print(f"  {c(RED, '⚠  User is in the docker group! Root equivalent.')}")
            findings.append({
                "title": "User in docker group",
                "description": "Docker group membership = root equivalent (docker run -v /:/mnt ...)",
                "severity": "Critical",
                "risk_type": "docker_group",
                "detail": f"User {user_info['username']} is in the docker group",
                "remediation": "Remove user from docker group and use proper RBAC."
            })

    if os.path.exists(docker_sock):
        sock_info = get_file_info(docker_sock)
        writable = is_writable(docker_sock)
        results["docker_sock_writable"] = writable
        if writable:
            print(f"  {c(RED, '⚠  Docker socket is WRITABLE! Container escape possible.')}")
            findings.append({
                "title": "Writable Docker socket",
                "description": "/var/run/docker.sock is writable - can spawn a privileged container",
                "severity": "Critical",
                "risk_type": "docker_socket",
                "detail": f"Socket permissions: {sock_info['mode'] if sock_info else 'unknown'}",
                "remediation": "Restrict access to docker.sock to root only."
            })
        print(f"  Docker socket: {c(GREEN, 'Exists')}{' ' + c(RED, '[Writable]') if writable else ''}")

    if lxd_installed:
        print(f"  LXC/LXD: {c(GREEN, 'Installed')}")
        user_info = get_current_user_info()
        if "lxd" in user_info["group_names"]:
            print(f"  {c(RED, '⚠  User is in the lxd group! Root equivalent.')}")
            findings.append({
                "title": "User in lxd group",
                "description": "LXD group membership = root equivalent (privilege escalation via container)",
                "severity": "Critical",
                "risk_type": "lxd_group",
                "detail": f"User {user_info['username']} is in the lxd group",
                "remediation": "Remove user from lxd group."
            })

    # Container runtime detection
    if os.path.isfile("/run/containerd/containerd.sock"):
        print(f"  ContainerD socket: {c(GREEN, 'Present')}")
    if os.path.isfile("/proc/1/cgroup"):
        cgroup = run_cmd("cat /proc/1/cgroup 2>/dev/null")
        if "docker" in cgroup or "kubepods" in cgroup or "containerd" in cgroup:
            print(f"  Container runtime detected in cgroup")
            if not in_docker:
                findings.append({
                    "title": "Running in containerized environment",
                    "description": "cgroup indicates container but no /.dockerenv",
                    "severity": "Low",
                    "risk_type": "container_root",
                    "detail": cgroup[:200],
                    "remediation": "Verify container security posture."
                })

    if not docker_installed and not lxd_installed and not in_docker:
        print(f"  {c(GREEN, '✓')} No container platforms detected.")

    # Check for Docker from PATH
    docker_paths = run_cmd("which docker docker-compose kubectl 2>/dev/null || true")
    results["container_binaries"] = docker_paths.splitlines() if docker_paths else []

    return findings, results


def check_weak_permissions():
    """Check for weak file permissions on sensitive files."""
    findings = []
    results = {"weak_permissions": [], "readable_shadow": False,
               "readable_ssh_keys": [], "readable_history": []}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[6] WEAK FILE PERMISSIONS ON SENSITIVE FILES')}")
    print(f"{c(CYAN, '═' * 60)}")

    # Check /etc/shadow readability
    if is_readable("/etc/shadow"):
        results["readable_shadow"] = True
        findings.append({
            "title": "/etc/shadow is readable",
            "description": "Password hashes are directly readable - offline cracking possible",
            "severity": "Critical",
            "risk_type": "weak_perms_shadow",
            "detail": "cat /etc/shadow reveals password hashes",
            "remediation": "chmod 640 /etc/shadow && chown root:shadow /etc/shadow"
        })
        print(f"  {c(RED, '⚠  /etc/shadow is READABLE!')}")

    # Check other sensitive files
    sensitive_checks = [
        ("/etc/passwd", "writable", os.W_OK),
        ("/etc/sudoers", "readable", os.R_OK),
        ("/etc/ssh/sshd_config", "readable", os.R_OK),
        ("/root", "readable", os.R_OK),
        ("/root/.bash_history", "readable", os.R_OK),
        ("/root/.ssh", "readable", os.R_OK),
    ]
    for spath, stype, smode in sensitive_checks:
        if os.path.exists(spath):
            accessible = os.access(spath, smode)
            if accessible:
                if spath == "/etc/passwd" and os.W_OK in [os.W_OK]:
                    findings.append({
                        "title": f"/etc/passwd is writable",
                        "description": "Can modify passwd to remove root password or create users",
                        "severity": "Critical",
                        "risk_type": "weak_perms_passwd",
                        "detail": "/etc/passwd is world-writable",
                        "remediation": "chmod 644 /etc/passwd"
                    })
                    print(f"  {c(RED, '⚠  /etc/passwd is WRITABLE!')}")
                elif spath == "/etc/sudoers":
                    findings.append({
                        "title": "/etc/sudoers is readable",
                        "description": "Can read sudo rules to find misconfigurations",
                        "severity": "Medium",
                        "risk_type": "weak_perms_etc",
                        "detail": "sudoers file is world-readable",
                        "remediation": "chmod 440 /etc/sudoers"
                    })
                elif spath == "/root":
                    findings.append({
                        "title": "Root home directory is accessible",
                        "description": "Can browse /root for sensitive files",
                        "severity": "High",
                        "risk_type": "weak_perms_etc",
                        "detail": "/root is readable by current user",
                        "remediation": "chmod 750 /root"
                    })
                    print(f"  {c(YELLOW, '→')} /root is accessible")
                elif spath == "/root/.bash_history":
                    findings.append({
                        "title": "Root bash history readable",
                        "description": "Can read root's command history",
                        "severity": "High",
                        "risk_type": "history_leak",
                        "detail": "/root/.bash_history is readable",
                        "remediation": "Restrict permissions on /root."
                    })
                elif spath == "/root/.ssh":
                    findings.append({
                        "title": "Root .ssh directory readable",
                        "description": "Can potentially read root SSH keys",
                        "severity": "Critical",
                        "risk_type": "ssh_key_leak",
                        "detail": "/root/.ssh is accessible",
                        "remediation": "chmod 700 /root/.ssh"
                    })
                    print(f"  {c(RED, '⚠  /root/.ssh is readable!')}")

    # SSH keys search
    ssh_key_locations = [
        "/home", "/root", "/etc/ssh"
    ]
    for base_dir in ssh_key_locations:
        if os.path.isdir(base_dir):
            key_files = run_cmd(f"find {base_dir} -name 'id_rsa' -o -name 'id_dsa' -o -name 'id_ecdsa' -o -name 'id_ed25519' 2>/dev/null")
            for kf in key_files.splitlines():
                if kf and os.path.isfile(kf) and is_readable(kf):
                    results["readable_ssh_keys"].append(kf)
                    findings.append({
                        "title": f"Readable SSH private key: {kf}",
                        "description": "SSH private key is readable - can authenticate as key owner",
                        "severity": "Critical",
                        "risk_type": "ssh_key_leak",
                        "detail": f"Key: {kf}",
                        "remediation": "chmod 600 on private keys."
                    })
                    print(f"  {c(RED, '⚠  Readable SSH key: {kf}')}")

    # History files
    history_files = run_cmd("find /home /root -name '.*_history' 2>/dev/null | head -50")
    for hf in history_files.splitlines():
        if hf and is_readable(hf):
            results["readable_history"].append(hf)
            findings.append({
                "title": f"Readable history file: {hf}",
                "description": "Command history may contain passwords or sensitive info",
                "severity": "Medium",
                "risk_type": "history_leak",
                "detail": f"File: {hf}",
                "remediation": "Restrict access to user home directories."
            })

    # Check cloud credentials
    cloud_dirs = [
        os.path.expanduser("~/.aws"), os.path.expanduser("~/.azure"),
        os.path.expanduser("~/.gcloud"), os.path.expanduser("~/.config/gcloud"),
        os.path.expanduser("~/.kube"),
    ]
    for cd in cloud_dirs:
        if os.path.isdir(cd):
            for root, dirs, files in os.walk(cd):
                for fn in files:
                    fp = os.path.join(root, fn)
                    if is_readable(fp):
                        results["cloud_creds"] = results.get("cloud_creds", [])
                        results["cloud_creds"].append(fp)
                        findings.append({
                            "title": f"Readable cloud credential: {fp}",
                            "description": "Cloud provider credentials are exposed",
                            "severity": "Critical",
                            "risk_type": "cloud_creds_leak",
                            "detail": f"File: {fp}",
                            "remediation": "Restrict permissions on cloud credential files."
                        })

    if not any(f["risk_type"] in ("weak_perms_shadow", "ssh_key_leak", "cloud_creds_leak") for f in findings):
        print(f"  {c(GREEN, '✓')} No weak permissions on critical files found.")
    else:
        print(f"  {c(RED, '⚠  Critical permission issues found!')}")

    return findings, results


def check_sensitive_files():
    """Search for credentials and sensitive data in config files."""
    findings = []
    results = {"password_matches": [], "files_scanned": 0}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[7] SENSITIVE FILE / CREDENTIAL SCAN')}")
    print(f"{c(CYAN, '═' * 60)}")

    search_dirs = ["/etc", "/opt", "/var/www", "/var/www/html"]
    files_scanned = 0
    password_matches = []

    for sd in search_dirs:
        if not os.path.isdir(sd):
            continue
        # Look for config files
        config_files = []
        for ext in [".conf", ".config", ".cfg", ".ini", ".env", ".yml", ".yaml",
                    ".xml", ".json", ".php", ".sql", ".my.cnf", ".pgpass", ".netrc"]:
            cmd = f"find {sd} -name '*{ext}' 2>/dev/null | head -200"
            cfiles = run_cmd(cmd, timeout=15).splitlines()
            config_files.extend(cfiles)

        for cf in config_files:
            if not cf or not os.path.isfile(cf):
                continue
            files_scanned += 1
            try:
                with open(cf, 'rb') as f:
                    # Only read first 50KB
                    content = f.read(51200)
                    for pattern in CREDENTIAL_PATTERNS:
                        matches = list(pattern.finditer(content))
                        if matches:
                            for m in matches[:3]:  # limit per file
                                matched_text = m.group().decode('utf-8', errors='replace')[:80]
                                entry = {"file": cf, "match": matched_text}
                                password_matches.append(entry)
                                results["password_matches"].append(entry)
                                print(f"  {c(YELLOW, '→')} {cf}: {c(DIM, matched_text)}")
                            findings.append({
                                "title": f"Possible credential in: {cf}",
                                "description": f"Pattern '{pattern.pattern.decode('utf-8','replace')[:40]}' matched in config file",
                                "severity": "High",
                                "risk_type": "password_in_file",
                                "detail": f"File: {cf}\nMatch: {matched_text}",
                                "remediation": "Remove hardcoded credentials from config files. Use environment variables or secrets management."
                            })
                            break
            except (OSError, IOError):
                pass

    results["files_scanned"] = files_scanned
    print(f"  Files scanned: {c(CYAN, str(files_scanned))}")
    print(f"  Credential patterns found: {c(RED, str(len(password_matches)))}" if password_matches
          else f"  {c(GREEN, '✓')} No obvious credential patterns found.")

    return findings, results


def check_capabilities():
    """Check for dangerous Linux capabilities."""
    findings = []
    results = {"capabilities": []}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[8] LINUX CAPABILITIES')}")
    print(f"{c(CYAN, '═' * 60)}")

    cap_cmd = "getcap -r / 2>/dev/null | head -200"
    cap_out = run_cmd(cap_cmd, timeout=30)

    if not cap_out:
        print(f"  {c(GREEN, '✓')} No capabilities found (or getcap not available).")
        return findings, results

    for line in cap_out.splitlines():
        if not line.strip():
            continue
        results["capabilities"].append(line.strip())
        print(f"  {line}")

        for hc in HIGH_RISK_CAPS:
            if hc in line:
                parts = line.split()
                binary_path = parts[0].rstrip(':') if parts else "unknown"
                findings.append({
                    "title": f"Dangerous capability: {line.strip()[:80]}",
                    "description": f"Binary has high-risk capability '{hc}'",
                    "severity": "High",
                    "risk_type": "capability_high",
                    "detail": f"Binary: {binary_path}\nCapability: {hc}",
                    "remediation": "Remove unnecessary capabilities. Use minimal required capabilities only."
                })
                break

    return findings, results


def check_sudo():
    """Check sudo permissions and misconfigurations."""
    findings = []
    results = {"sudo_l_output": "", "sudo_exploitable_bins": []}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[9] SUDO PRIVILEGES')}")
    print(f"{c(CYAN, '═' * 60)}")

    sudo_l = run_cmd("sudo -l 2>/dev/null || echo 'No sudo access or password required'")
    results["sudo_l_output"] = sudo_l

    if "not allowed to run sudo" in sudo_l.lower() or "no sudo" in sudo_l.lower():
        print(f"  {c(YELLOW, '→')} Current user has no sudo privileges.")
        return findings, results

    print(f"  {c(GREEN, '✓')} Sudo is accessible!")
    print(f"\n  Sudo -l output:")
    for line in sudo_l.splitlines():
        print(f"    {line}")

    # Check for exploitable sudo entries
    if "(root)" in sudo_l and "NOPASSWD" in sudo_l:
        findings.append({
            "title": "Passwordless sudo access",
            "description": "Current user can run commands as root without password",
            "severity": "High",
            "risk_type": "sudo_nopass",
            "detail": "sudo -l shows NOPASSWD access as root",
            "remediation": "Remove NOPASSWD from sudoers or restrict commands."
        })

    # Look for known GTFO bins in sudo output
    for bin_name in GTFOBINS:
        if bin_name in sudo_l.lower():
            results["sudo_exploitable_bins"].append(bin_name)
            findings.append({
                "title": f"Exploitable sudo binary: {bin_name}",
                "description": f"Known GTFO binary '{bin_name}' can be run via sudo",
                "severity": "Critical",
                "risk_type": "sudo_exploitable",
                "detail": f"Binary: {bin_name}\nsudo -l includes this binary\nGTFOBins: https://gtfobins.org/#{bin_name}",
                "remediation": "Remove the binary from sudoers or restrict arguments."
            })
            print(f"  {c(RED, f'⚠  Exploitable: {bin_name} (GTFOBins)')}")

    # Check for LD_PRELOAD sudo exploit
    env_keep = run_cmd("sudo -l 2>/dev/null | grep -i 'env_keep\\|LD_PRELOAD'")
    if env_keep:
        findings.append({
            "title": "LD_PRELOAD via sudo (env_keep)",
            "description": "LD_PRELOAD is preserved in sudo environment - shared object injection possible",
            "severity": "High",
            "risk_type": "sudo_exploitable",
            "detail": "env_keep includes LD_PRELOAD in sudoers",
            "remediation": "Remove LD_PRELOAD from env_keep in sudoers."
        })
        print(f"  {c(YELLOW, '→')} LD_PRELOAD preserved in sudo environment!")

    return findings, results


def check_processes():
    """Check running processes for privilege escalation vectors."""
    findings = []
    results = {"processes": [], "processes_as_root": []}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[10] RUNNING PROCESSES')}")
    print(f"{c(CYAN, '═' * 60)}")

    ps_out = run_cmd("ps aux --forest 2>/dev/null || ps aux 2>/dev/null", timeout=10)
    results["processes"] = ps_out.splitlines() if ps_out else []

    # Look for processes running as root that we might interact with
    root_procs = run_cmd("ps -u root -o pid,user,comm 2>/dev/null | head -50")
    if root_procs:
        results["processes_as_root"] = root_procs.splitlines()
        print(f"  Processes running as root (sample):")
        for line in root_procs.splitlines()[:20]:
            print(f"    {line}")

    # Check for tmux/screen sessions to hijack
    tmux_sessions = run_cmd("tmux ls 2>/dev/null || true")
    screen_sessions = run_cmd("screen -ls 2>/dev/null || true")
    if tmux_sessions:
        results["tmux_sessions"] = tmux_sessions
        findings.append({
            "title": "Active tmux sessions found",
            "description": "Can attach to existing tmux sessions for privilege escalation",
            "severity": "High",
            "risk_type": "tmux_screen_session",
            "detail": f"Tmux sessions:\n{tmux_sessions}",
            "remediation": "Ensure tmux sessions are properly secured and not running as root."
        })
        print(f"  {c(YELLOW, '→')} Tmux sessions available: {tmux_sessions[:100]}")

    if screen_sessions and "No Sockets" not in screen_sessions:
        results["screen_sessions"] = screen_sessions
        findings.append({
            "title": "Active screen sessions found",
            "description": "Can attach to existing screen sessions",
            "severity": "High",
            "risk_type": "tmux_screen_session",
            "detail": f"Screen sessions:\n{screen_sessions}",
            "remediation": "Secure screen sessions appropriately."
        })
        print(f"  {c(YELLOW, '→')} Screen sessions available: {screen_sessions[:100]}")

    return findings, results


def check_environment():
    """Check environment variables for privilege escalation vectors."""
    findings = []
    results = {"env_vars": {}}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[11] ENVIRONMENT VARIABLES')}")
    print(f"{c(CYAN, '═' * 60)}")

    for key, val in sorted(os.environ.items()):
        results["env_vars"][key] = val

    # Check for dangerous variables
    dangerous_vars = {
        "LD_PRELOAD": "Can be used for shared object injection",
        "LD_LIBRARY_PATH": "Can load malicious libraries",
        "LD_AUDIT": "Can load audit libraries",
        "LD_DEBUG": "Debug information leak",
        "LD_RUN_PATH": "Library search path hijacking",
        "LD_KEEPDIR": "Library loading behavior",
        "PYTHONPATH": "Python module hijacking",
        "PERL5LIB": "Perl library hijacking",
        "RUBYLIB": "Ruby library hijacking",
        "BASH_ENV": "Bash environment file injection",
        "ENV": "Shell environment file injection",
        "PROMPT_COMMAND": "Command execution before prompt display",
        "DISPLAY": "X11 display manipulation",
        "DBUS_SESSION_BUS_ADDRESS": "D-Bus hijacking",
        "GIO_EXTRA_MODULES": "GLib module injection",
        "GTK_MODULES": "GTK module injection",
        "GST_PLUGIN_PATH": "GStreamer plugin injection",
        "GVFS_DISABLE": "GVFS disable",
        "GVFS_REMOTE": "GVFS remote",
    }

    print(f"  Checking {len(os.environ)} environment variables...")
    for var, desc in dangerous_vars.items():
        if var in os.environ:
            findings.append({
                "title": f"Dangerous env var set: {var}={os.environ[var][:80]}",
                "description": desc,
                "severity": "High" if var in ("LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "PROMPT_COMMAND") else "Medium",
                "risk_type": "env_hijack",
                "detail": f"{var}={os.environ[var]}",
                "remediation": f"Unset {var} or restrict its usage."
            })
            print(f"  {c(YELLOW, '→')} {var}={os.environ[var][:80]}")

    # Check umask
    umask_val = run_cmd("umask")
    if umask_val:
        results["umask"] = umask_val
        try:
            umask_int = int(umask_val, 8)
            if umask_int & 0o022 == 0:
                findings.append({
                    "title": f"Weak umask: {umask_val}",
                    "description": "Default umask allows group/other write by default",
                    "severity": "Low",
                    "risk_type": "umask_weak",
                    "detail": f"Current umask: {umask_val}",
                    "remediation": "Set umask to 027 or more restrictive in /etc/profile or ~/.bashrc"
                })
                print(f"  {c(YELLOW, '→')} Weak umask: {umask_val}")
        except ValueError:
            pass

    if not findings:
        print(f"  {c(GREEN, '✓')} No dangerous environment variables found.")

    return findings, results


def check_kernel():
    """Check kernel version for known exploits."""
    findings = []
    results = {}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[12] KERNEL VERSION & EXPLOIT SUGGESTION')}")
    print(f"{c(CYAN, '═' * 60)}")

    uname = run_cmd("uname -a")
    kernel = run_cmd("uname -r")
    os_release = run_cmd("cat /etc/os-release 2>/dev/null | head -5")
    hostname = socket.gethostname()

    results["uname"] = uname
    results["kernel"] = kernel
    results["hostname"] = hostname

    print(f"  Hostname: {c(CYAN, hostname)}")
    print(f"  Kernel:  {c(CYAN, kernel)}")
    print(f"  OS:      {c(CYAN, os_release[:120] if os_release else 'Unknown')}")
    print(f"  Uptime:  {c(CYAN, run_cmd('uptime')[:100])}")

    # Known vulnerable kernels (classic examples for reference)
    vuln_kernels = {
        "2.6.": "CVE-2016-0728 (keyctl), CVE-2016-5195 (Dirty Cow)",
        "3.0.": "CVE-2016-5195 (Dirty Cow)",
        "3.1.": "CVE-2016-5195 (Dirty Cow)",
        "3.2.": "CVE-2016-5195 (Dirty Cow)",
        "3.3.": "CVE-2016-5195 (Dirty Cow)",
        "3.4.": "CVE-2016-5195 (Dirty Cow)",
        "3.5.": "CVE-2016-5195 (Dirty Cow)",
        "3.6.": "CVE-2016-5195 (Dirty Cow)",
        "3.7.": "CVE-2016-5195 (Dirty Cow)",
        "3.8.": "CVE-2016-5195 (Dirty Cow)",
        "3.9.": "CVE-2016-5195 (Dirty Cow)",
        "3.10": "CVE-2016-5195 (Dirty Cow)",
        "3.11": "CVE-2016-5195 (Dirty Cow)",
        "3.12": "CVE-2016-5195 (Dirty Cow)",
        "3.13": "CVE-2016-5195 (Dirty Cow)",
        "3.14": "CVE-2016-5195 (Dirty Cow)",
        "3.15": "CVE-2016-5195 (Dirty Cow)",
        "3.16": "CVE-2016-5195 (Dirty Cow)",
        "3.17": "CVE-2016-5195 (Dirty Cow)",
        "3.18": "CVE-2016-5195 (Dirty Cow)",
        "3.19": "CVE-2016-5195 (Dirty Cow)",
        "4.0.": "CVE-2016-5195 (Dirty Cow)",
        "4.1.": "CVE-2016-5195 (Dirty Cow)",
        "4.2.": "CVE-2016-5195 (Dirty Cow)",
        "4.3.": "CVE-2016-5195 (Dirty Cow)",
        "4.4.": "CVE-2017-1000112 (DCCP double-free), CVE-2017-6074 (DCCP)",
        "4.5.": "CVE-2017-1000112, CVE-2017-6074",
        "4.6.": "CVE-2017-1000112, CVE-2017-6074",
        "4.7.": "CVE-2017-1000112, CVE-2017-6074",
        "4.8.": "CVE-2017-1000112, CVE-2017-6074, CVE-2017-16995 (eBPF)",
        "4.9.": "CVE-2017-1000112, CVE-2017-16995 (eBPF)",
        "4.10": "CVE-2017-16995 (eBPF)",
        "4.11": "CVE-2017-16995 (eBPF)",
        "4.12": "CVE-2017-16995 (eBPF)",
        "4.13": "CVE-2017-16995 (eBPF)",
        "4.14": "CVE-2017-16995 (eBPF)",
        "4.15": "CVE-2018-18955 (user ns)",
        "4.16": "CVE-2018-18955",
        "4.17": "CVE-2018-18955",
        "4.18": "CVE-2018-18955",
        "4.19": "CVE-2019-13272 (PTRACE_TRACEME)",
        "4.20": "CVE-2019-13272",
        "5.0.": "CVE-2019-13272",
        "5.1.": "CVE-2019-13272, CVE-2021-22555 (heap overflow)",
        "5.2.": "CVE-2021-22555",
        "5.3.": "CVE-2021-22555, CVE-2021-3490 (eBPF)",
        "5.4.": "CVE-2021-22555, CVE-2021-3490, CVE-2022-0847 (Dirty Pipe)",
        "5.5.": "CVE-2021-22555, CVE-2021-3490, CVE-2022-0847",
        "5.6.": "CVE-2021-22555, CVE-2021-3490, CVE-2022-0847",
        "5.7.": "CVE-2021-22555, CVE-2021-3490, CVE-2022-0847",
        "5.8.": "CVE-2021-22555, CVE-2021-3490, CVE-2022-0847, CVE-2021-27365 (heap)",
        "5.9.": "CVE-2021-22555, CVE-2022-0847",
        "5.10": "CVE-2021-22555, CVE-2022-0847",
        "5.11": "CVE-2022-0847 (Dirty Pipe), CVE-2022-29582 (io_uring)",
        "5.12": "CVE-2022-0847, CVE-2022-29582",
        "5.13": "CVE-2022-0847, CVE-2022-29582",
        "5.14": "CVE-2022-0847, CVE-2022-29582",
        "5.15": "CVE-2022-0847, CVE-2022-29582, CVE-2023-0386 (overlayfs)",
        "5.16": "CVE-2023-0386 (overlayfs), CVE-2023-3269 (stack guard)",
        "5.17": "CVE-2023-0386, CVE-2024-1086 (nf_tables)",
        "5.18": "CVE-2023-0386, CVE-2024-1086",
        "5.19": "CVE-2023-0386, CVE-2024-1086",
        "6.0.": "CVE-2023-0386, CVE-2024-1086",
        "6.1.": "CVE-2024-1086 (NF_CT_FRAG6), CVE-2024-27316 (netfilter)",
        "6.2.": "CVE-2024-1086",
        "6.3.": "CVE-2024-1086",
        "6.4.": "CVE-2024-1086",
        "6.5.": "CVE-2024-1086, CVE-2024-27316",
        "6.6.": "CVE-2024-27316 (netfilter)",
    }

    suggested_exploits = []
    for ver_prefix, vuln_desc in vuln_kernels.items():
        if kernel.startswith(ver_prefix):
            suggested_exploits.append((ver_prefix, vuln_desc))

    if suggested_exploits:
        results["suggested_exploits"] = suggested_exploits
        print(f"  {c(RED, '⚠  Potentially vulnerable kernel detected:')}")
        for prefix, desc in suggested_exploits:
            print(f"    {c(YELLOW, f'→ {prefix}: {desc}')}")
            findings.append({
                "title": f"Potentially vulnerable kernel: {kernel}",
                "description": f"Kernel version may be vulnerable to: {desc}",
                "severity": "High",
                "risk_type": "kernel_vuln",
                "detail": f"Kernel: {uname}\nPotential exploits: {desc}",
                "remediation": "Update to latest kernel/patched version."
            })
    else:
        print(f"  {c(GREEN, '✓')} Kernel not in known vulnerable database (always verify manually).")
        results["suggested_exploits"] = []

    return findings, results


def check_nfs():
    """Check NFS exports for no_root_squash."""
    findings = []
    results = {"exports": []}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[13] NFS EXPORTS')}")
    print(f"{c(CYAN, '═' * 60)}")

    exports = run_cmd("cat /etc/exports 2>/dev/null")
    if exports:
        results["exports"] = exports.splitlines()
        for line in exports.splitlines():
            print(f"  {line}")
            if "no_root_squash" in line:
                findings.append({
                    "title": "NFS export with no_root_squash",
                    "description": "Can mount export and create SUID binaries as root",
                    "severity": "Critical",
                    "risk_type": "nfs_no_root_squash",
                    "detail": f"Export: {line.strip()}",
                    "remediation": "Remove no_root_squash or restrict export to specific hosts."
                })
                print(f"    {c(RED, '⚠  no_root_squash detected!')}")
    else:
        print(f"  {c(GREEN, '✓')} No NFS exports found (or not configured).")

    return findings, results


def check_iptables():
    """Check if firewall rules allow easy escape."""
    findings = []
    results = {}

    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[14] FIREWALL / NETWORK RULES (Quick)')}")
    print(f"{c(CYAN, '═' * 60)}")

    iptables = run_cmd("iptables -L -n 2>/dev/null || echo 'No iptables access'")
    results["iptables"] = iptables.splitlines() if iptables else []

    if iptables and "No iptables" not in iptables:
        print(f"  Current iptables rules:")
        for line in iptables.splitlines()[:20]:
            print(f"    {line}")
    else:
        print(f"  {c(YELLOW, '→')} No iptables access (needs root).")

    # Check listening services
    ss_out = run_cmd("ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null || echo 'No network tools'")
    results["listening"] = ss_out.splitlines() if ss_out else []
    print(f"  Listening services:")
    for line in ss_out.splitlines()[:15]:
        print(f"    {line}")

    return findings, results


def check_users_groups():
    """Enumerate users and groups for potential privesc vectors."""
    findings = []
    results = {}
    
    print(f"\n{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, '[15] USERS & GROUPS')}")
    print(f"{c(CYAN, '═' * 60)}")

    user_info = get_current_user_info()
    print(f"  Current user: {c(CYAN, user_info['username'])} (uid={user_info['uid']})")
    print(f"  Groups: {c(CYAN, ', '.join(user_info['group_names']))}")

    # Check for other users' home dirs
    home_base = "/home"
    if os.path.isdir(home_base):
        users = [u for u in os.listdir(home_base) 
                 if os.path.isdir(os.path.join(home_base, u)) and u != user_info['username']]
        for u in users:
            uhome = os.path.join(home_base, u)
            if is_readable(uhome):
                findings.append({
                    "title": f"Readable home directory: {uhome}",
                    "description": f"Can browse {u}'s home directory for sensitive files",
                    "severity": "Medium",
                    "risk_type": "weak_perms_etc",
                    "detail": f"Home: {uhome}",
                    "remediation": "chmod 750 on user home directories."
                })
        
        results["other_users"] = users
        if users:
            print(f"  Other users: {', '.join(users[:10])}")

    # Check /etc/passwd for password hashes
    passwd_hashes = run_cmd("cat /etc/passwd | grep -v '^[^:]*:[x*!]' 2>/dev/null")
    if passwd_hashes:
        results["passwd_hashes"] = passwd_hashes.splitlines()
        print(f"  {c(RED, '⚠  Password hashes found in /etc/passwd!')}")
        findings.append({
            "title": "Password hashes in /etc/passwd",
            "description": "Some users have password hashes directly in /etc/passwd instead of /etc/shadow",
            "severity": "Critical",
            "risk_type": "weak_perms_passwd",
            "detail": passwd_hashes[:500],
            "remediation": "Move hashes to /etc/shadow and set 'x' in /etc/passwd."
        })

    # Check sudoers and users with sudo
    sudoers_users = run_cmd("grep -v '^#' /etc/sudoers 2>/dev/null | grep -v '^$' || true")
    if sudoers_users:
        results["sudoers"] = sudoers_users.splitlines()
        print(f"  Sudoers entries:")
        for line in sudoers_users.splitlines()[:15]:
            print(f"    {line}")

    return findings, results


def check_tcp_wrappers():
    """Check for inetd/xinetd services."""
    findings = []
    results = {}
    
    inetd_conf = run_cmd("cat /etc/inetd.conf 2>/dev/null || echo 'No inetd'")
    xinetd_conf = run_cmd("cat /etc/xinetd.conf 2>/dev/null || echo 'No xinetd'")
    
    if inetd_conf and "No inetd" not in inetd_conf:
        results["inetd"] = inetd_conf.splitlines()
    if xinetd_conf and "No xinetd" not in xinetd_conf:
        results["xinetd"] = xinetd_conf.splitlines()
    
    return findings, results


# ──────────────────────────────────────────────
# Report Generation
# ──────────────────────────────────────────────

def generate_json_report(all_results, all_findings, risk_score, runtime):
    """Generate structured JSON report."""
    user_info = get_current_user_info()
    
    report = {
        "tool": "Linux Privesc Checker",
        "version": VERSION,
        "scan_date": datetime.datetime.now().isoformat(),
        "runtime_seconds": round(runtime, 2),
        "host": {
            "hostname": socket.gethostname(),
            "kernel": run_cmd("uname -r"),
            "architecture": platform.machine(),
            "os": run_cmd("cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'=' -f2" or "Unknown").strip('"'),
            "uptime": run_cmd("uptime -p 2>/dev/null || uptime"),
        },
        "current_user": user_info,
        "risk_assessment": {
            "total_findings": len(all_findings),
            "risk_score": risk_score,
            "risk_level": "Critical" if risk_score >= 75 else "High" if risk_score >= 50 else "Medium" if risk_score >= 25 else "Low",
            "critical_count": sum(1 for f in all_findings if f.get("severity") == "Critical"),
            "high_count": sum(1 for f in all_findings if f.get("severity") == "High"),
            "medium_count": sum(1 for f in all_findings if f.get("severity") == "Medium"),
            "low_count": sum(1 for f in all_findings if f.get("severity") == "Low"),
        },
        "findings": all_findings,
        "details": {k: v for k, v in all_results.items() if v},
    }
    return report


def generate_html_report(json_report):
    """Generate a self-contained HTML report."""
    findings = json_report.get("findings", [])
    risk = json_report.get("risk_assessment", {})
    host = json_report.get("host", {})
    user = json_report.get("current_user", {})

    findings_rows = ""
    for f in findings:
        sev = f.get("severity", "Info")
        color = "#dc3545" if sev == "Critical" else "#fd7e14" if sev == "High" else "#ffc107" if sev == "Medium" else "#28a745"
        findings_rows += f"""
        <tr>
            <td><span class="badge" style="background:{color}">{sev}</span></td>
            <td>{f.get('title', '')}</td>
            <td><small>{f.get('description', '')}</small></td>
            <td><pre class="mb-0"><small>{f.get('detail', '')[:200]}</small></pre></td>
        </tr>"""

    critical = risk.get("critical_count", 0)
    high = risk.get("high_count", 0)
    medium = risk.get("medium_count", 0)
    low = risk.get("low_count", 0)
    score = risk.get("risk_score", 0)
    level = risk.get("risk_level", "Unknown")

    risk_color = "#dc3545" if score >= 75 else "#fd7e14" if score >= 50 else "#ffc107" if score >= 25 else "#28a745"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Linux Privesc Checker Report</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, sans-serif; background: #f8f9fa; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); color: white; padding: 2rem 0; }}
        .risk-score {{ font-size: 3rem; font-weight: bold; }}
        .stat-card {{ border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        pre {{ background: #1e1e1e; color: #d4d4d4; padding: 0.5rem; border-radius: 5px; max-height: 100px; overflow-y: auto; }}
        .badge {{ font-size: 0.8rem; }}
        .findings-table {{ font-size: 0.9rem; }}
        .severity-critical {{ border-left: 4px solid #dc3545; }}
        .severity-high {{ border-left: 4px solid #fd7e14; }}
        .severity-medium {{ border-left: 4px solid #ffc107; }}
        .severity-low {{ border-left: 4px solid #28a745; }}
        .footer {{ background: #1a1a2e; color: #aaa; padding: 1rem 0; text-align: center; }}
    </style>
</head>
<body>
    <div class="header">
        <div class="container">
            <h1 class="mb-0">🔍 Linux Privesc Checker</h1>
            <p class="mb-0 mt-2">Security Assessment Report — {json_report.get('scan_date', '')[:19].replace('T', ' ')}</p>
            <small>v{json_report.get('version', '')} | Host: {host.get('hostname', 'unknown')} | Kernel: {host.get('kernel', 'unknown')}</small>
        </div>
    </div>

    <div class="container mt-4">
        <div class="row">
            <div class="col-md-4">
                <div class="card stat-card text-center p-3">
                    <h5>Risk Score</h5>
                    <div class="risk-score" style="color: {risk_color}">{score}</div>
                    <span class="badge" style="background:{risk_color}; font-size:1rem;">{level}</span>
                </div>
            </div>
            <div class="col-md-8">
                <div class="card stat-card p-3">
                    <h5>Finding Severity Breakdown</h5>
                    <div class="row text-center mt-3">
                        <div class="col-3">
                            <h3 style="color:#dc3545">{critical}</h3>
                            <small>Critical</small>
                        </div>
                        <div class="col-3">
                            <h3 style="color:#fd7e14">{high}</h3>
                            <small>High</small>
                        </div>
                        <div class="col-3">
                            <h3 style="color:#ffc107">{medium}</h3>
                            <small>Medium</small>
                        </div>
                        <div class="col-3">
                            <h3 style="color:#28a745">{low}</h3>
                            <small>Low</small>
                        </div>
                    </div>
                    <hr>
                    <div class="row small">
                        <div class="col-6">
                            <strong>User:</strong> {user.get('username', 'unknown')} (uid={user.get('uid', '?')})
                        </div>
                        <div class="col-6">
                            <strong>Groups:</strong> {', '.join(user.get('group_names', []))}
                        </div>
                        <div class="col-6 mt-1">
                            <strong>Total Findings:</strong> {risk.get('total_findings', 0)}
                        </div>
                        <div class="col-6 mt-1">
                            <strong>Scan Duration:</strong> {json_report.get('runtime_seconds', 0)}s
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <div class="card mt-4 stat-card">
            <div class="card-header bg-dark text-white">
                <h5 class="mb-0">📋 All Findings ({len(findings)})</h5>
            </div>
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-striped table-hover findings-table mb-0">
                        <thead class="table-dark">
                            <tr>
                                <th style="width:80px">Severity</th>
                                <th style="width:30%">Title</th>
                                <th>Description</th>
                                <th style="width:25%">Detail</th>
                            </tr>
                        </thead>
                        <tbody>
                            {findings_rows if findings_rows else '<tr><td colspan="4" class="text-center text-muted py-3">No findings — system appears well-hardened.</td></tr>'}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="card mt-4 stat-card">
            <div class="card-header bg-dark text-white">
                <h5 class="mb-0">💡 Quick Wins / Exploitation Paths</h5>
            </div>
            <div class="card-body">
                <ul class="mb-0">
"""
    if critical:
        html += f'<li class="mb-1"><strong style="color:#dc3545">{critical} CRITICAL</strong> findings — immediate exploitation likely possible.</li>\n'
    if high:
        html += f'<li class="mb-1"><strong style="color:#fd7e14">{high} HIGH</strong> findings — privilege escalation likely achievable.</li>\n'
    if score >= 50:
        html += '<li class="mb-1">🔑 Check GTFOBins <code>(https://gtfobins.org)</code> for SUID/SGID/sudo exploitation methods.</li>\n'
        html += '<li class="mb-1">📂 Check writable directories for cron job or systemd service injection.</li>\n'
    if any(f.get('risk_type') == 'suid_gtfo' for f in findings):
        html += '<li class="mb-1">🎯 SUID GTFO binaries found — run <code>&lt;binary&gt; --help</code> or check GTFOBins for exploit commands.</li>\n'
    if any(f.get('risk_type') == 'writable_shadow' for f in findings):
        html += '<li class="mb-1">🔓 /etc/shadow is writable/readable — crack hashes offline with <code>john</code> or <code>hashcat</code>.</li>\n'
    if any(f.get('risk_type') in ('docker_group', 'docker_socket', 'lxd_group') for f in findings):
        html += '<li class="mb-1">🐳 Container escape vector found — <code>docker run -v /:/mnt -it alpine</code> for root access.</li>\n'
    if any(f.get('risk_type') == 'sudo_nopass' for f in findings):
        html += '<li class="mb-1">🔑 NOPASSWD sudo access — run <code>sudo su -</code> for root shell.</li>\n'
    if any(f.get('risk_type') == 'sudo_exploitable' for f in findings):
        html += '<li class="mb-1">🎭 Exploitable sudo entries found — check GTFOBins for the specific binary.</li>\n'
    if any(f.get('risk_type') == 'weak_perms_shadow' for f in findings):
        html += '<li class="mb-1">📄 /etc/shadow readable — <code>cat /etc/shadow | cut -d: -f1,2</code> to extract hashes.</li>\n'
    if any(f.get('risk_type') == 'ssh_key_leak' for f in findings):
        html += '<li class="mb-1">🔑 SSH private keys readable — use them directly: <code>ssh -i &lt;key&gt; user@host</code>.</li>\n'
    if any(f.get('risk_type') == 'cloud_creds_leak' for f in findings):
        html += '<li class="mb-1">☁️ Cloud credentials exposed — check ~/.aws, ~/.azure, ~/.gcloud for immediate lateral movement.</li>\n'
    if any(f.get('risk_type') == 'kernel_vuln' for f in findings):
        html += '<li class="mb-1">💥 Kernel may be vulnerable — check exploit-db or <code>linux-exploit-suggester.sh</code>.</li>\n'

    html += """                </ul>
            </div>
        </div>
    </div>

    <div class="footer mt-4">
        <div class="container">
            <small>Generated by Linux Privesc Checker v""" + VERSION + """ | HackerAI</small>
        </div>
    </div>
</body>
</html>"""
    return html


# ──────────────────────────────────────────────
# Main Entry Point
# ──────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Linux Privesc Checker — Comprehensive privilege escalation enumeration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              python3 linux_privesc_checker.py
              python3 linux_privesc_checker.py --quick
              python3 linux_privesc_checker.py --output-dir ./reports
              python3 linux_privesc_checker.py --quick --output-dir ./reports
        """)
    )
    parser.add_argument("--quick", "-q", action="store_true",
                       help="Skip time-consuming checks (cron contents, full file scans)")
    parser.add_argument("--output-dir", "-o", default="./privesc_reports",
                       help="Directory for output reports (default: ./privesc_reports)")
    parser.add_argument("--html-only", action="store_true",
                       help="Generate only HTML report (no JSON)")
    parser.add_argument("--json-only", action="store_true",
                       help="Generate only JSON report (no HTML)")
    parser.add_argument("--no-color", action="store_true",
                       help="Disable colored output")
    args = parser.parse_args()

    if args.no_color:
        globals()['GREEN'] = globals()['RED'] = globals()['YELLOW'] = ''
        globals()['CYAN'] = globals()['MAGENTA'] = globals()['BOLD'] = ''
        globals()['RESET'] = globals()['DIM'] = ''

    start_time = datetime.datetime.now()

    print(f"""
{c(BOLD)}{c(CYAN, '╔══════════════════════════════════════════════════════════════════╗')}
{c(CYAN, '║')}            {c(BOLD, 'LINUX PRIVESC CHECKER v' + VERSION)}               {c(CYAN, '║')}
{c(CYAN, '║')}     Comprehensive Privilege Escalation Enumeration Tool       {c(CYAN, '║')}
{c(CYAN, '╚══════════════════════════════════════════════════════════════════╝')}{RESET}
    """)

    print(f"  Started: {c(CYAN, datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
    print(f"  Mode:    {c(CYAN, 'Quick' if args.quick else 'Full')}")
    print(f"  User:    {c(CYAN, get_current_user_info()['username'])}")

    all_findings = []
    all_results = {}

    # ── Run all checks ──
    checks = [
        ("Kernel & System Info", check_kernel),
        ("Users & Groups", check_users_groups),
        ("SUID/SGID Binaries", check_suid_sgid),
        ("Sudo Privileges", check_sudo),
        ("Writable PATH Entries", check_writable_path),
        ("World-Writable Files", check_writable_files),
        ("Cron Jobs", check_cron),
        ("Containers / Virtualization", check_docker_lxc),
        ("Weak File Permissions", check_sensitive_files) if not args.quick else ("Weak File Permissions", check_weak_permissions),
        ("Linux Capabilities", check_capabilities),
        ("Running Processes", check_processes),
        ("Environment Variables", check_environment),
        ("NFS Exports", check_nfs),
        ("Firewall & Network", check_iptables),
        ("Sensitive Files / Credentials", check_sensitive_files) if not args.quick else None,
    ]

    checks = [c for c in checks if c is not None]

    for check_name, check_func in checks:
        try:
            findings, details = check_func()
            all_findings.extend(findings)
            all_results[check_func.__name__] = details
        except Exception as e:
            print(f"  {c(RED, f'[ERROR during {check_name}]: {e}')}")

    # ── Calculate risk ──
    risk_score = calculate_risk_score(all_findings)
    runtime = (datetime.datetime.now() - start_time).total_seconds()

    # ── Summary ──
    print(f"\n{c(BOLD)}{c(CYAN, '═' * 60)}")
    print(f"{c(BOLD, 'SUMMARY')}")
    print(f"{c(CYAN, '═' * 60)}{RESET}")

    critical = sum(1 for f in all_findings if f["severity"] == "Critical")
    high = sum(1 for f in all_findings if f["severity"] == "High")
    medium = sum(1 for f in all_findings if f["severity"] == "Medium")
    low = sum(1 for f in all_findings if f["severity"] == "Low")

    risk_color = RED if risk_score >= 50 else YELLOW if risk_score >= 25 else GREEN
    risk_label = "CRITICAL" if risk_score >= 75 else "HIGH" if risk_score >= 50 else "MEDIUM" if risk_score >= 25 else "LOW"

    print(f"\n  {c(BOLD, 'Findings:')}")
    print(f"    {c(RED, f'Critical: {critical}')}")
    print(f"    {c(YELLOW, f'High:     {high}')}")
    print(f"    {c(YELLOW, f'Medium:   {medium}')}")
    print(f"    {c(GREEN, f'Low:      {low}')}")
    print(f"\n  {c(BOLD, 'Risk Score:')} {c(risk_color, f'{risk_score}/100 ({risk_label})')}")
    print(f"  {c(BOLD, 'Scan Time:')} {c(CYAN, f'{runtime:.1f}s')}")

    # Top 5 critical findings
    critical_findings = [f for f in all_findings if f["severity"] in ("Critical", "High")]
    if critical_findings:
        print(f"\n  {c(BOLD, 'Top Exploitation Paths:')}")
        for f in critical_findings[:5]:
            color = RED if f["severity"] == "Critical" else YELLOW
            print(f"    {c(color, '→')} {f['title'][:100]}")

    # ── Generate Reports ──
    report_data = generate_json_report(all_results, all_findings, risk_score, runtime)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if not args.html_only:
        json_path = output_dir / f"privesc_report_{socket.gethostname()}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(json_path, 'w') as f:
            json.dump(report_data, f, indent=2, default=str)
        print(f"\n  {c(GREEN, '✓')} JSON report saved: {json_path}")

    if not args.json_only:
        html_content = generate_html_report(report_data)
        html_path = output_dir / f"privesc_report_{socket.gethostname()}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        with open(html_path, 'w') as f:
            f.write(html_content)
        print(f"  {c(GREEN, '✓')} HTML report saved: {html_path}")

    print(f"\n{c(BOLD)}{c(CYAN, '═' * 60)}")
    print(f"{c(CYAN, 'Scan complete. Always verify findings manually before exploitation.')}")
    print(f"{c(CYAN, '═' * 60)}{RESET}\n")


if __name__ == "__main__":
    main()
