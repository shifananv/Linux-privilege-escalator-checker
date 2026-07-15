#!/bin/bash
# Linux Privesc Quick Checker - Bash version
# Works on any system with standard UNIX tools

echo "========================================"
echo " LINUX PRIVESC QUICK CHECK"
echo " Target: $(hostname)"
echo " User:   $(whoami)"
echo " Date:   $(date)"
echo "========================================"

echo ""
echo "=== [1] SYSTEM INFO ==="
echo "Kernel: $(uname -a)"
echo "Hostname: $(hostname)"
echo "OS: $(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2 | tr -d '\"')"
echo "Uptime: $(uptime -p 2>/dev/null || uptime)"

echo ""
echo "=== [2] CURRENT USER ==="
id
echo "Groups: $(groups)"
echo "Sudo: $(sudo -l 2>/dev/null || echo 'No sudo access')"
echo "Can we sudo without password?"
sudo -n true 2>/dev/null && echo "  >> YES: Passwordless sudo!" || echo "  >> No passwordless sudo"

echo ""
echo "=== [3] SUID BINARIES ==="
echo "SUID files:"
find / -type f -perm -4000 2>/dev/null | while read f; do
    echo "  $f ($(stat -c '%U:%G' $f 2>/dev/null))"
done

echo ""
echo "=== [4] SGID BINARIES ==="
find / -type f -perm -2000 2>/dev/null | while read f; do
    echo "  $f ($(stat -c '%U:%G' $f 2>/dev/null))"
done

echo ""
echo "=== [5] WORLD-WRITABLE FILES (sample) ==="
echo "Files in /etc writable by anyone:"
find /etc -type f -perm -0002 2>/dev/null | while read f; do
    echo "  [WARNING] $f"
done

echo ""
echo "=== [6] WORLD-WRITABLE DIRECTORIES ==="
find / -type d -perm -0002 2>/dev/null | head -20

echo ""
echo "=== [7] PATH INJECTION ==="
echo "PATH=$PATH"
echo "Checking for writable PATH directories..."
for dir in $(echo $PATH | tr ':' ' '); do
    if [ -w "$dir" ]; then
        echo "  [WARNING] Writable PATH: $dir"
    fi
done

echo ""
echo "=== [8] CRON JOBS ==="
echo "/etc/crontab:"
cat /etc/crontab 2>/dev/null || echo "  (not found)"
echo ""
echo "Cron directories:"
for dir in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    if [ -d "$dir" ]; then
        echo "  $dir:"
        ls -la "$dir" 2>/dev/null | grep -v '^total' | while read line; do
            file=$(echo "$line" | awk '{print $NF}')
            filepath="$dir/$file"
            if [ -f "$filepath" ] && [ -w "$filepath" ]; then
                echo "    [WARNING WRITABLE] $line"
            else
                echo "    $line"
            fi
        done
    fi
done

echo ""
echo "=== [9] DOCKER/LXC ==="
if [ -f "/.dockerenv" ]; then
    echo "  >> RUNNING IN DOCKER CONTAINER"
fi
docker ps 2>/dev/null && echo "  >> DOCKER AVAILABLE" || echo "  Docker: not accessible"
if [ -S "/var/run/docker.sock" ]; then
    echo "  >> Docker socket exists"
    if [ -w "/var/run/docker.sock" ]; then
        echo "  [WARNING] Docker socket is WRITABLE!"
    fi
fi
groups | grep -q docker && echo "  [WARNING] User in docker group!"
groups | grep -q lxd && echo "  [WARNING] User in lxd group!"
which lxc 2>/dev/null && echo "  LXC/LXD installed" || true

echo ""
echo "=== [10] SENSITIVE FILES ==="
echo "Checking /etc/shadow..."
if [ -r "/etc/shadow" ]; then
    echo "  [WARNING] /etc/shadow is READABLE!"
    head -5 /etc/shadow
fi
echo "Checking /etc/passwd..."
if [ -w "/etc/passwd" ]; then
    echo "  [WARNING] /etc/passwd is WRITABLE!"
fi
echo "Checking /root..."
if [ -r "/root" ]; then
    echo "  [WARNING] /root is accessible!"
    ls -la /root/ 2>/dev/null
fi
echo "Checking for SSH keys..."
find /home /root -name "id_rsa" -o -name "id_dsa" -o -name "id_ecdsa" -o -name "id_ed25519" 2>/dev/null | while read k; do
    if [ -r "$k" ]; then
        echo "  [WARNING] Readable SSH key: $k"
    fi
done

echo ""
echo "=== [11] CAPABILITIES ==="
cap_output=$(getcap -r / 2>/dev/null)
if [ -n "$cap_output" ]; then
    echo "$cap_output" | head -30
    echo "$cap_output" | grep -q "cap_setuid\|cap_sys_admin\|cap_dac_override" && \
        echo "  [WARNING] High-risk capabilities found!"
else
    echo "  (getcap not available or no capabilities)"
fi

echo ""
echo "=== [12] LISTENING SERVICES ==="
ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null || echo "  (no network tools)"

echo ""
echo "=== [13] HISTORY & CREDENTIALS ==="
echo "Checking for history files..."
find /home /root -name ".*_history" 2>/dev/null | while read h; do
    if [ -r "$h" ]; then
        echo "  Readable: $h"
        echo "  Last 5 lines:"
        tail -5 "$h" 2>/dev/null
    fi
done

echo ""
echo "=== [14] WRITABLE SYSTEMD SERVICES ==="
find /etc/systemd /lib/systemd -name "*.service" -type f 2>/dev/null | while read s; do
    if [ -w "$s" ]; then
        echo "  [WARNING] Writable service: $s"
    fi
done

echo ""
echo "=== [15] NFS EXPORTS ==="
cat /etc/exports 2>/dev/null | grep -v '^#' | grep -v '^$' || echo "  (no exports)"
cat /etc/exports 2>/dev/null | grep -q "no_root_squash" && \
    echo "  [WARNING] no_root_squash detected!"

echo ""
echo "========================================"
echo " SCAN COMPLETE"
echo " PS C: $(ps aux | grep -c '')"
echo "========================================"
