#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -u
here=$(cd "$(dirname "$0")" && pwd)
out=${DIFF_OUT:-/state/diff}
label=$(ansible --version | head -1 | sed -E 's/.*core ([0-9.a-z]+).*/\1/')
[ -n "$label" ] || { echo "no usable ansible on PATH" >&2; exit 2; }
hub=${ANSIBLE_WARM_HUB:-/state/target/release/ansible-warm-hub}
status=0
mkdir -p "$out"
cd /lab/ansible
hosts=$(ansible "${DIFF_HOSTS:-targets}" --list-hosts 2>/dev/null | tail -n +2 | tr -d ' ' | paste -sd, -)
[ -n "$hosts" ] || { echo "the host pattern ${DIFF_HOSTS:-targets} matches no hosts" >&2; exit 2; }
for pipelining in ${PIPELINING:-True False}; do
  for mode in vanilla warm; do
    pkill -x ssh; pkill -x ansible-warm-hu; sleep 0.5; rm -f /tmp/cm-*
    run="$out/$label-$pipelining-$mode"
    rm -rf "$run" && mkdir -p "$run"
    (
      export ANSIBLE_CALLBACKS_ENABLED=record ANSIBLE_CALLBACK_PLUGINS="$here/callback_plugins" \
        ANSIBLE_LIBRARY="$here/library" ANSIBLE_ACTION_PLUGINS="$here/action_plugins" ANSIBLE_PIPELINING=$pipelining DIFF_RECORD="$run.jsonl" \
        ANSIBLE_COLLECTIONS_PATH="${DIFF_COLLECTIONS:+$DIFF_COLLECTIONS:}/root/.ansible/collections:/usr/share/ansible/collections"
      if [ $mode = warm ]; then
        export ANSIBLE_TRANSPORT=jan_krueger.warm.ssh ANSIBLE_WARM_HUB="$hub" \
          LAB_DOCKER_CONNECTION=jan_krueger.warm.docker LAB_PODMAN_CONNECTION=jan_krueger.warm.podman \
          ANSIBLE_COLLECTIONS_PATH="/src/python:$ANSIBLE_COLLECTIONS_PATH"
      fi
      ansible-playbook -vvv "$here/probes.yml" -e run_root="$run" -e diff_hosts="${DIFF_HOSTS:-targets}" > "$run.log" 2>&1
      rc=$?
      echo "$label pipelining=$pipelining $mode: exit $rc"
      [ $rc -eq 0 ] || { grep -A3 "^fatal:" "$run.log" | grep -v "^--" | head -8 | sed 's/^/   /'; exit 1; }
      if [ $mode = warm ]; then
        awk '/^TASK \[/ { t = $0; sub(/^TASK \[/, "", t); sub(/\] \**$/, "", t) }
             /ansible-warm: ((exec|put|fetch) via plain (ssh|docker|podman)|module ran in the shell at vanilla speed)|\[WARNING\]: ansible-warm/ {
               l = $0; w = (l ~ /\[WARNING\]/); sub(/.*ansible-warm: /, "", l); sub(/ total=[^ ]*$/, "", l)
               print t ": " (w ? "warning: " : "") l }' "$run.log" > "$run.fallbacks"
        sort "$run.fallbacks" | uniq -c | sed 's/^/   /'
        if grep -vE -f "$here/expected-fallbacks" "$run.fallbacks" | grep -q .; then
          echo "   unexpected fallback or warning:"
          grep -vE -f "$here/expected-fallbacks" "$run.fallbacks" | sort -u | sed 's/^/     /'
          exit 1
        fi
        for host in $(echo "$hosts" | tr , ' '); do
          grep -q "ansible-warm: agent for $host as " "$run.log" || { echo "   no agent on $host"; exit 1; }
        done
      fi
    ) || status=1
  done
  python3 "$here/compare.py" "$out/$label-$pipelining-vanilla.jsonl" "$out/$label-$pipelining-warm.jsonl" \
    "$out/$label-$pipelining-vanilla" "$out/$label-$pipelining-warm" "$hosts" > "$out/$label-$pipelining.diff" || status=1
  tail -1 "$out/$label-$pipelining.diff"
  if ! diff -r "$out/$label-$pipelining-vanilla/fetched" "$out/$label-$pipelining-warm/fetched" > /dev/null; then
    echo "fetched files differ"; status=1
  fi
done
exit $status
