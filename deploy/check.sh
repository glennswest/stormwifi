#!/bin/sh
# All checks run, also after one has failed, so that one build tells everything.
set -u
cd "$(dirname "$0")/.." || exit 1
failed=
check() {
    "$@" || failed="$failed
  $*"
}
locked=
[ ! -f Cargo.lock ] || locked=--locked
check cargo fmt --all --check
check cargo test $locked --workspace --no-fail-fast
check cargo clippy $locked --workspace --all-targets -- -D warnings
check bash deploy/check-stubs.sh
[ -z "$failed" ] || {
    echo "failed:$failed" >&2
    exit 1
}
