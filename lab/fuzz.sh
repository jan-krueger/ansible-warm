#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
home="$here/lab/.state/fuzz-home"
toolchain=${FUZZ_TOOLCHAIN:-nightly-2026-12-18}
mkdir -p "$home"
exec docker run --rm -i --user "$(id -u):$(id -g)" \
    -e HOME=/home/fuzz -e CARGO_HOME=/home/fuzz/cargo -e RUSTUP_HOME=/home/fuzz/rustup \
    -e PATH=/home/fuzz/cargo/bin:/usr/local/cargo/bin:/usr/bin:/bin \
    -e FUZZ_TOOLCHAIN="$toolchain" -e FUZZ_FORK="${FUZZ_FORK:-0}" \
    -v "$home:/home/fuzz" -v "$here:/src" -w /src/fuzz rust:1-bookworm sh -eu -c '
        if [ ! -x /home/fuzz/cargo/bin/rustup ]; then
            mkdir -p /home/fuzz/cargo/bin
            cp /usr/local/cargo/bin/rustup /home/fuzz/cargo/bin/
            for p in cargo rustc rustdoc; do ln -sf rustup /home/fuzz/cargo/bin/$p; done
        fi
        rustup toolchain list | grep -q "^$FUZZ_TOOLCHAIN" ||
            rustup toolchain install "$FUZZ_TOOLCHAIN" --profile minimal >&2
        [ -x /home/fuzz/cargo/bin/cargo-fuzz ] ||
            cargo +"$FUZZ_TOOLCHAIN" install cargo-fuzz --version 0.13.2 --locked >&2
        exec sh run.sh "$@"' sh "$@"
