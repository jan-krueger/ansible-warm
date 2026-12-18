#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
tc qdisc replace dev eth0 root netem delay "${LAB_DELAY:-22ms}"
install -d -m 700 /root/.ssh
install -m 600 /state/lab_key /root/.ssh/id_ed25519
exec sleep infinity
