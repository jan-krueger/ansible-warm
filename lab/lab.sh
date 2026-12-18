#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")"

compose() { docker compose -f compose.yml "$@"; }
ctl() { compose exec -T controller "$@"; }

up() {
  mkdir -p .state/hostkeys/{jump,target-a,target-b}
  [ -f .state/lab_key ] || ssh-keygen -q -t ed25519 -N '' -C ansible-warm-lab -f .state/lab_key
  compose up -d --build --wait 2>/dev/null || compose up -d --build
  sleep 2
  {
    ctl ssh-keyscan -t ed25519 jump
    compose exec -T jump ssh-keyscan -t ed25519 target-a target-b
  } 2>/dev/null | sort -u > .state/known_hosts
  echo "lab is up; known_hosts has $(wc -l < .state/known_hosts) entries"
}

bench() {
  local hosts="${1:-target-a}"; shift || true
  local modes=("${@:-vanilla mitogen}")
  read -r -a modes <<< "${modes[*]}"
  for mode in "${modes[@]}"; do
    ctl sh -c 'pkill -x ssh || true; rm -f /tmp/cm-*'
    local env=()
    case "$mode" in
      vanilla) ;;
      mitogen) env=(-e ANSIBLE_STRATEGY=mitogen_linear
                    -e ANSIBLE_STRATEGY_PLUGINS=/opt/ansible/lib/python3.11/site-packages/ansible_mitogen/plugins/strategy) ;;
      *) echo "unknown mode $mode" >&2; exit 2 ;;
    esac
    echo "== $mode on $hosts"
    compose exec -T "${env[@]}" controller \
      sh -c "ansible-playbook bench.yml -e bench_hosts=$hosts > /state/bench-$mode.log 2>&1; echo exit \$?"
  done
  ctl python3 /src/lab/bench-report.py "${modes[@]}"
}

case "${1:-}" in
  up) up ;;
  down) compose down -v ;;
  shell) compose exec controller bash ;;
  bench) shift; bench "$@" ;;
  *) echo "usage: $0 up | down | shell | bench [hosts] [modes...]" >&2; exit 2 ;;
esac
