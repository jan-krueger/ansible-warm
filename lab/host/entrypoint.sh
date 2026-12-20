#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

mkdir -p /hostkeys
[ -f /hostkeys/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N '' -f /hostkeys/ssh_host_ed25519_key

id ops >/dev/null 2>&1 || useradd -m -s /bin/bash -u 1000 ops
install -d -m 700 -o ops -g ops /home/ops/.ssh
install -m 600 -o ops -g ops /state/lab_key.pub /home/ops/.ssh/authorized_keys
passwd -l ops >/dev/null

case "${SUDO_MODE:-none}" in
  nopasswd) echo 'ops ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ops ;;
  password) echo 'ops ALL=(ALL) ALL' > /etc/sudoers.d/ops
            echo "ops:${SUDO_PASSWORD}" | chpasswd ;;
  none)     rm -f /etc/sudoers.d/ops ;;
esac
[ -f /etc/sudoers.d/ops ] && chmod 440 /etc/sudoers.d/ops

if [ -n "${SU_PASSWORD:-}" ]; then
  id app >/dev/null 2>&1 || useradd -m -s /bin/bash -u 1001 app
  printf 'root:%s\napp:%s\n' "$SU_PASSWORD" "$SU_PASSWORD" | chpasswd
fi

if [ -n "${SUDO_AUTH_DELAY:-}" ] && ! grep -q auth-delay /etc/pam.d/sudo; then
  printf '#!/bin/sh\nsleep %s\n' "$SUDO_AUTH_DELAY" > /usr/local/bin/auth-delay
  chmod 755 /usr/local/bin/auth-delay
  sed -i '1i auth optional pam_exec.so quiet /usr/local/bin/auth-delay' /etc/pam.d/sudo
fi

cat > /etc/ssh/sshd_config.d/lab.conf <<CONF
HostKey /hostkeys/ssh_host_ed25519_key
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowTcpForwarding ${ALLOW_TCP_FORWARDING:-no}
CONF

exec /usr/sbin/sshd -D -e
