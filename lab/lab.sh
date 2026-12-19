#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")"
here="$PWD"

compose() { docker compose -f compose.yml "$@"; }
ctl() { compose exec -T controller "$@"; }

up() {
  mkdir -p .state/hostkeys/{jump,target-a,target-b,target-py37,target-py38,target-py313}
  [ -f .state/lab_key ] || ssh-keygen -q -t ed25519 -N '' -C ansible-warm-lab -f .state/lab_key
  compose up -d --build --wait
  local tries=0
  while :; do
    {
      ctl ssh-keyscan -t ed25519 jump
      compose exec -T jump ssh-keyscan -t ed25519 target-a target-b target-py37 target-py38 target-py313
    } 2>/dev/null | sort -u > .state/known_hosts
    [ "$(wc -l < .state/known_hosts)" -eq 6 ] && break
    tries=$((tries + 1))
    if [ $tries -ge 30 ]; then
      echo "only $(wc -l < .state/known_hosts) of 6 hosts answered ssh-keyscan" >&2
      exit 1
    fi
    sleep 1
  done
  echo "lab is up; known_hosts has 6 entries"
}

build_hub() {
  mkdir -p "$here/.state/target" "$here/.state/cargo-registry"
  docker run --rm -v "$here/..:/src:ro" -v "$here/.state/target:/target" \
    -v "$here/.state/cargo-registry:/usr/local/cargo/registry" \
    -e CARGO_TARGET_DIR=/target -w /src rust:1-bookworm \
    cargo build --release --locked -q -p ansible-warm-hub
}

bench() {
  local hosts="${1:-target-a}"; shift || true
  local modes=("${@:-vanilla mitogen}")
  read -r -a modes <<< "${modes[*]}"
  for mode in "${modes[@]}"; do
    ctl sh -c 'pkill -x ssh || true; pkill -x ansible-warm-hu || true; rm -f /tmp/cm-*'
    local env=()
    case "$mode" in
      vanilla) ;;
      mitogen) env=(-e ANSIBLE_STRATEGY=mitogen_linear
                    -e ANSIBLE_STRATEGY_PLUGINS=/opt/ansible/lib/python3.11/site-packages/ansible_mitogen/plugins/strategy) ;;
      warm) build_hub
            env=(-e ANSIBLE_TRANSPORT=warm
                 -e ANSIBLE_CONNECTION_PLUGINS=/src/plugins/connection
                 -e ANSIBLE_DOC_FRAGMENT_PLUGINS=/src/plugins/doc_fragments
                 -e ANSIBLE_WARM_HUB=/state/target/release/ansible-warm-hub) ;;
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
  build-hub) build_hub ;;
  *) echo "usage: $0 up | down | shell | build-hub | bench [hosts] [modes...]" >&2; exit 2 ;;
esac
