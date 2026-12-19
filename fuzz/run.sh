#!/bin/sh
set -eu
cd "$(dirname "$0")"
seconds=${1:-60}
toolchain=${FUZZ_TOOLCHAIN:-nightly}
fork=${FUZZ_FORK:-0}
cargo +"$toolchain" fuzz build
mkdir -p logs
pids=""
for t in $(cargo +"$toolchain" fuzz list); do
    mkdir -p "corpus/$t" "artifacts/$t"
    seeds=""
    [ -d "seeds/$t" ] && seeds="seeds/$t"
    dict=""
    [ -f "$t.dict" ] && dict="-dict=$t.dict"
    mode=""
    [ "$fork" -gt 0 ] && mode="-fork=$fork -ignore_crashes=1 -ignore_timeouts=1"
    cargo +"$toolchain" fuzz run "$t" "corpus/$t" $seeds -- \
        -max_total_time="$seconds" -max_len=8192 -timeout=5 -rss_limit_mb=2048 \
        -use_value_profile=1 $mode $dict > "logs/$t.log" 2>&1 &
    pids="$pids $!:$t"
done
status=0
for p in $pids; do
    t=${p#*:}
    wait "${p%%:*}" || status=1
    found=$(find "artifacts/$t" -type f | wc -l)
    [ "$found" -eq 0 ] || status=1
    echo "$t: $found finding(s), $(grep -E '^#[0-9]+' "logs/$t.log" | tail -n 1 | cut -c1-110)"
    grep -E -m3 -A3 'panicked|ERROR: libFuzzer' "logs/$t.log" || true
done
exit "$status"
