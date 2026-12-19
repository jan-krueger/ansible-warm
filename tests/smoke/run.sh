#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
here=$(cd "$(dirname "$0")" && pwd)
venv=${1:?usage: run.sh VENV [HOST] [REMOTE_USER]}
host=${2:-localhost}
user=${3:-$(id -un)}
log=$(mktemp)
"$venv/bin/ansible-playbook" -vvv -i "${SMOKE_INVENTORY:-$host,}" --limit "$host" "$here/smoke.yml" > "$log" 2>&1 ||
  { tail -n 40 "$log"; exit 1; }
grep -E "^TASK|ansible-warm:" "$log" | sed -E 's/ total=.*//'
for who in "$user" root; do
  grep -q "ansible-warm: agent for $host as $who " "$log" || { echo "no agent as $who"; exit 1; }
done
if grep -E "ansible-warm: .* via plain ssh" "$log" | grep -v "no ssh master yet" | grep -q .; then
  echo "unexpected fallback to plain ssh"
  exit 1
fi
echo "smoke test passed"
