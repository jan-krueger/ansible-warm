#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
versions=("${@:-2.12 2.16 lab 2.20 devel}")
read -r -a versions <<< "${versions[*]}"
status=0
for version in "${versions[@]}"; do
  release=$version label=$version
  if [ "$version" = lab ]; then
    release=$(sed -n 's/^ARG ANSIBLE_CORE_VERSION=\([0-9]*\.[0-9]*\).*/\1/p' "$here/../../lab/controller/Dockerfile")
    label="lab ($release)"
  fi
  echo "== ansible-core $label"
  case "$release" in
    2.1[2-6]) hosts=targets,target-py37,containers ;;
    2.1[7-9]) hosts='targets,target-py38,target-py313,containers,!*-py37' ;;
    *) hosts='targets,target-py313,containers,!*-py37' ;;
  esac
  case "$release" in
    2.1[2-5]) collections=docker-3.13.10+podman-1.18.1 ;;
    2.1[6-9]) collections=docker-4.8.11+podman-1.21.2 ;;
    *) collections=docker-5.4.2+podman-1.21.2 ;;
  esac
  "$here/../with-ansible.sh" "$version" env DIFF_HOSTS="$hosts" DIFF_COLLECTIONS="/state/collections/$collections" \
    sh /src/tests/differential/run.sh || status=1
done
exit $status
