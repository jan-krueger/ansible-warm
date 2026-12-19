#!/bin/sh
echo "script $# args: $*"
echo "home=$HOME user=$(id -un) cwd=$(pwd) lang=${LANG-unset} lc_ctype=${LC_CTYPE-unset} umask=$(umask)"
echo "to stderr" >&2
exit 2
