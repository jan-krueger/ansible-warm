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
  clients
  containers
  collections
}

PODMAN_REMOTE=v6.2.1
PODMAN_REMOTE_SHA256=e2cb9cf9e3aa486cda4dea18036ee3c99af7a80a8145d49a16e6ea9c59bd4d2a

clients() {
  mkdir -p .state/bin
  [ -x .state/bin/docker ] || docker run --rm --entrypoint cat docker:27-cli /usr/local/bin/docker > .state/bin/docker
  chmod 755 .state/bin/docker
  if [ ! -x .state/bin/podman ]; then
    local tmp
    tmp=$(mktemp -d)
    curl -fsSL -o "$tmp/podman.tar.gz" \
      "https://github.com/containers/podman/releases/download/$PODMAN_REMOTE/podman-remote-static-linux_amd64.tar.gz"
    echo "$PODMAN_REMOTE_SHA256  $tmp/podman.tar.gz" | sha256sum -c --quiet
    tar -xzf "$tmp/podman.tar.gz" -C "$tmp"
    install -m 755 "$tmp"/bin/podman-remote-static-linux_amd64 .state/bin/podman
    rm -rf "$tmp"
  fi
}

engine() {
  docker run --rm -i -v ansible-warm-lab_engine-sockets:/sockets -v "$here/containers:/ctx:ro" \
    -e DOCKER_HOST=unix:///sockets/docker.sock -e CONTAINER_HOST=unix:///sockets/podman.sock \
    -v "$here/.state/bin:/clients:ro" --entrypoint /bin/sh docker:27-cli -c "$1"
}

containers() {
  engine '
    set -e
    for engine in docker podman; do
      cli=/clients/$engine
      for spec in debian12=debian:12-slim alpine=alpine:3.21 py37=python:3.7-slim-bookworm py313=python:3.13-slim-bookworm; do
        name=warm-$engine-${spec%%=*}
        $cli build -q --build-arg BASE=${spec#*=} --label ansible-warm-lab=1 -t "$name" /ctx >/dev/null
        $cli rm -f "$name" >/dev/null 2>&1 || true
        $cli run -d --init --name "$name" --label ansible-warm-lab=1 "$name" sleep infinity >/dev/null
        echo "$engine container $name"
      done
    done'
}

collections() {
  local set
  for set in docker-3.13.10+podman-1.18.1 docker-4.8.11+podman-1.21.2 docker-5.4.2+podman-1.21.2; do
    local docker=${set%%+*} podman=${set#*+}
    [ -d ".state/collections/$set/ansible_collections/containers/podman" ] && continue
    ctl ansible-galaxy collection install --no-deps -p "/state/collections/$set" \
      "community.docker:==${docker#docker-}" "containers.podman:==${podman#podman-}" >/dev/null 2>&1
    echo "collections $set"
  done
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
    local collections=/state/collections/docker-4.8.11+podman-1.21.2:/root/.ansible/collections:/usr/share/ansible/collections
    local env=(-e ANSIBLE_COLLECTIONS_PATH=$collections)
    case "$mode" in
      vanilla) ;;
      mitogen) env+=(-e ANSIBLE_STRATEGY=mitogen_linear
                     -e ANSIBLE_STRATEGY_PLUGINS=/opt/ansible/lib/python3.11/site-packages/ansible_mitogen/plugins/strategy
                     -e LAB_DOCKER_CONNECTION=docker -e LAB_PODMAN_CONNECTION=podman) ;;
      warm) build_hub
            env=(-e ANSIBLE_TRANSPORT=jan_krueger.warm.ssh
                 -e ANSIBLE_COLLECTIONS_PATH=/src/python:$collections
                 -e LAB_DOCKER_CONNECTION=jan_krueger.warm.docker -e LAB_PODMAN_CONNECTION=jan_krueger.warm.podman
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
  containers) clients; containers; collections ;;
  shell) compose exec controller bash ;;
  bench) shift; bench "$@" ;;
  build-hub) build_hub ;;
  *) echo "usage: $0 up | down | shell | build-hub | containers | bench [hosts] [modes...]" >&2; exit 2 ;;
esac
