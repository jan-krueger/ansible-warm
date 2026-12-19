#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
stages=("${@:-static hub agent plugin differential}")
read -r -a stages <<< "${stages[*]}"
pythons=(${PYTHONS:-3.6 3.7 3.8 3.9 3.10 3.11 3.12 3.13 3.13-alpine})
ansibles=(${ANSIBLES:-2.12 2.16 lab 2.20 devel})
failed=()

step() {
  local name=$1 log
  shift
  echo "-- $name"
  log=$(mktemp)
  if ! "$@" > "$log" 2>&1; then
    tail -n 80 "$log" | sed 's/^/   /'
    failed+=("$name")
  fi
  rm -f "$log"
}

static() {
  step "cargo fmt" cargo fmt --all --check
  step "cargo clippy" cargo clippy -q --all-targets -- -D warnings
  step "python syntax" python3 -m py_compile agent/ansible_warm_agent.py python/ansible_collections/jan_krueger/warm/plugins/connection/ssh.py
}

hub() {
  step "hub tests" cargo test -q
}

agent() {
  local py
  for py in "${pythons[@]}"; do
    local image=python:$py-slim
    [[ $py == *-* ]] && image=python:$py
    step "agent tests on python $py" docker run --rm -e LANG=C -v "$root/agent:/agent:ro" "$image" \
      sh -c 'cd / && python3 -m unittest discover -s /agent/tests'
  done
}

plugin() {
  local version
  for version in "${ansibles[@]}"; do
    step "plugin tests on ansible-core $version" tests/with-ansible.sh "$version" \
      sh -c 'cd /src && python -m unittest discover -s tests/unit/plugins/connection'
  done
}

differential() {
  step "lab hub build" lab/lab.sh build-hub
  local versions=() version
  for version in "${ansibles[@]}"; do
    [ "$version" = lab ] && versions+=(2.19) || versions+=("$version")
  done
  echo "-- differential suite"
  tests/differential/matrix.sh "${versions[@]}" || failed+=("differential suite")
}

for stage in "${stages[@]}"; do
  echo "== $stage"
  case $stage in
    static | hub | agent | plugin | differential) "$stage" ;;
    *) echo "unknown stage; stages are: static hub agent plugin differential"; failed+=("$stage") ;;
  esac
done
if [ ${#failed[@]} -gt 0 ]; then
  printf 'FAILED: %s\n' "${failed[@]}"
  exit 1
fi
echo "all checks passed"
