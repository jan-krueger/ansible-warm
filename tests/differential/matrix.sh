#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
lab="$root/lab"
versions=("${@:-2.12 2.16 2.19 devel}")
read -r -a versions <<< "${versions[*]}"
status=0

image_for() {
  case "$1" in
    2.12|2.13|2.14) echo python:3.10-slim-bookworm ;;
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

for version in "${versions[@]}"; do
  echo "== ansible-core $version"
  if [ "$version" = 2.19 ]; then
    docker compose -f "$lab/compose.yml" exec -T controller sh /src/tests/differential/run.sh || status=1
    continue
  fi
  docker run --rm --network ansible-warm-lab_edge \
    -v "ansible-warm-venv-$version:/venv" -v "$lab/.state:/state" \
    -v "$lab/ansible:/lab/ansible:ro" -v "$root:/src:ro" \
    -e SPEC="$(spec_for "$version")" "$(image_for "$version")" sh -c '
      export DEBIAN_FRONTEND=noninteractive
      apt-get -qq update >/dev/null && apt-get -qq install -y --no-install-recommends openssh-client procps >/dev/null 2>&1
      install -d -m 700 /root/.ssh && install -m 600 /state/lab_key /root/.ssh/id_ed25519
      if [ ! -x /venv/bin/ansible-playbook ]; then
        python3 -m venv /venv && /venv/bin/pip -q install "$SPEC" >/tmp/pip.log 2>&1 || { tail -3 /tmp/pip.log; exit 1; }
      fi
      sed -i "1s|^#!python\$|#!/venv/bin/python3|" /venv/bin/ansible*
      PATH=/venv/bin:$PATH sh /src/tests/differential/run.sh' || status=1
done
exit $status
