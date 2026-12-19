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
for pipelining in ${PIPELINING:-True False}; do
  for mode in vanilla warm; do
    pkill -x ssh; pkill -x ansible-warm-hu; sleep 0.5; rm -f /tmp/cm-*
    run="$out/$label-$pipelining-$mode"
    rm -rf "$run" && mkdir -p "$run"
    (
      export ANSIBLE_CALLBACKS_ENABLED=record ANSIBLE_CALLBACK_PLUGINS="$here/callback_plugins" \
        ANSIBLE_LIBRARY="$here/library" ANSIBLE_PIPELINING=$pipelining DIFF_RECORD="$run.jsonl"
      if [ $mode = warm ]; then
        export ANSIBLE_TRANSPORT=warm ANSIBLE_CONNECTION_PLUGINS=/src/plugins/connection \
          ANSIBLE_DOC_FRAGMENT_PLUGINS=/src/plugins/doc_fragments ANSIBLE_WARM_HUB="$hub"
      fi
      ansible-playbook -vvv "$here/probes.yml" -e run_root="$run" -e diff_hosts="${DIFF_HOSTS:-targets}" > "$run.log" 2>&1
      rc=$?
      echo "$label pipelining=$pipelining $mode: exit $rc"
      [ $rc -eq 0 ] || { grep -A3 "^fatal:" "$run.log" | grep -v "^--" | head -8 | sed 's/^/   /'; exit 1; }
      if [ $mode = warm ]; then
        grep -oE "ansible-warm: (agent for [^ ]+ as [^ ]+|[a-z]+ via plain ssh|module ran in the shell at vanilla speed: [^/]*)" "$run.log" \
          | sed -E 's/^ansible-warm: //; s/ +$//' | sort | uniq -c | sed 's/^/   /'
        if grep -E "ansible-warm: (module ran in the shell at vanilla speed|[a-z]+ via plain ssh)" "$run.log" \
            | grep -vE "vanilla speed: (${EXPECTED_FALLBACKS:-LANG needs a fresh interpreter})" | grep -q .; then
          echo "   unexpected fallback to vanilla speed"
          exit 1
        fi
      fi
    ) || status=1
  done
  python3 "$here/compare.py" "$out/$label-$pipelining-vanilla.jsonl" "$out/$label-$pipelining-warm.jsonl" \
    "$out/$label-$pipelining-vanilla" "$out/$label-$pipelining-warm" > "$out/$label-$pipelining.diff" || status=1
  tail -1 "$out/$label-$pipelining.diff"
  if ! diff -r "$out/$label-$pipelining-vanilla/fetched" "$out/$label-$pipelining-warm/fetched" > /dev/null; then
    echo "fetched files differ"; status=1
  fi
done
exit $status
