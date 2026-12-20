# SPDX-License-Identifier: GPL-3.0-or-later
ARG BASE=debian:12-slim
FROM ${BASE}
RUN if command -v apk >/dev/null; then \
      apk add --no-cache python3 sudo shadow; \
    else \
      apt-get update && apt-get install -y --no-install-recommends sudo \
      && { command -v python3 >/dev/null || apt-get install -y --no-install-recommends python3; } \
      && rm -rf /var/lib/apt/lists/*; \
    fi \
    && useradd -m -u 1001 -s /bin/sh app \
    && useradd -m -u 1002 -s /bin/sh ops \
    && echo 'ops:lab-container-password' | chpasswd \
    && echo 'app ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/app \
    && echo 'ops ALL=(ALL) ALL' > /etc/sudoers.d/ops \
    && chmod 440 /etc/sudoers.d/app /etc/sudoers.d/ops
