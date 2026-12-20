#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
lab="$root/lab"
version=${1:?usage: with-ansible.sh VERSION COMMAND...}
shift

image_for() {
  case "$1" in
    2.12) echo python:3.8-slim-bookworm ;;
    2.13|2.14) echo python:3.10-slim-bookworm ;;
    2.15|2.16|2.17|2.18|2.19|2.20) echo python:3.12-slim-bookworm ;;
    *) echo python:3.13-slim-bookworm ;;
  esac
}

spec_for() {
  case "$1" in
    devel) echo "https://github.com/ansible/ansible/archive/devel.tar.gz" ;;
    *) echo "ansible-core~=$1.0" ;;
  esac
}

image=$(image_for "$version")
python=${image#python:}
python=${python%%-*}

if [ "$version" = lab ]; then
  exec docker compose -f "$lab/compose.yml" exec -T controller "$@"
fi
exec docker run --rm --network ansible-warm-lab_edge \
  -v "ansible-warm-venv-$version-py$python:/venv" -v "$lab/.state:/state" \
  -v "$lab/ansible:/lab/ansible:ro" -v "$root:/src:ro" -v ansible-warm-lab_engine-sockets:/sockets \
  -e DOCKER_HOST=unix:///sockets/docker.sock -e CONTAINER_HOST=unix:///sockets/podman.sock \
  -e SPEC="$(spec_for "$version")" "$image" sh -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get -qq update >/dev/null && apt-get -qq install -y --no-install-recommends openssh-client procps >/dev/null 2>&1
    install -d -m 700 /root/.ssh && install -m 600 /state/lab_key /root/.ssh/id_ed25519
    if [ ! -x /venv/bin/ansible-playbook ]; then
      python3 -m venv /venv && /venv/bin/pip -q install "$SPEC" >/tmp/pip.log 2>&1 || { tail -3 /tmp/pip.log; exit 1; }
    fi
    sed -i "1s|^#!python\$|#!/venv/bin/python3|" /venv/bin/ansible*
    export PATH=/venv/bin:$PATH:/state/bin
    exec "$@"' with-ansible "$@"
