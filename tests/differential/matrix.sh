#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
versions=("${@:-2.12 2.16 2.19 devel}")
read -r -a versions <<< "${versions[*]}"
status=0
for version in "${versions[@]}"; do
  echo "== ansible-core $version"
  [ "$version" = 2.19 ] && where=lab || where=$version
  case "$version" in
    2.1[2-6]) hosts=targets,target-py37 ;;
    2.1[7-9]|2.20) hosts=targets,target-py38,target-py313 ;;
    *) hosts=targets,target-py313 ;;
  esac
  "$here/../with-ansible.sh" "$where" env DIFF_HOSTS="$hosts" sh /src/tests/differential/run.sh || status=1
done
exit $status
