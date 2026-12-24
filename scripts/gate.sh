#!/usr/bin/env bash
# All checks of one review round: a PASS or FAIL line for each, and at the end
# "GATE: N failure(s)" (exit status 1 if N is not 0).
#
# Needs PostgreSQL (SECMAIL_TEST_PG, by default database secmail_test on
# 127.0.0.1 as postgres/postgres), Redis on 127.0.0.1:6379, cargo-audit and the
# DLP tools (see .github/workflows/ci.yml). SKIP_ANALYZER=1: without Go.
#
# Build output goes to $GATE_TARGET (default rust/target-gate): another build
# of the same package in the same directory may leave its programs there.
set -u
cd "$(dirname "$0")/.." || exit 2
export CARGO_TARGET_DIR=${GATE_TARGET:-$PWD/rust/target-gate}
export SECMAIL_TEST_PG=${SECMAIL_TEST_PG:-host=127.0.0.1 user=postgres password=postgres dbname=secmail_test}
export SECMAIL_TEST_REDIS=${SECMAIL_TEST_REDIS:-redis://127.0.0.1:6379/}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

lane() { : > "$out/$1"; lane=$1; }
check() { # name, command...
  local name=$1 log=$out/$lane.log
  shift
  if "$@" > "$log" 2>&1; then
    echo "PASS $name" >> "$out/$lane"
  else
    { echo "FAIL $name"
      grep -A6 -E 'panicked|^error|FAILED|^FAIL' "$log" | head -60 | sed 's/^/    /'
      echo "    ..."; tail -12 "$log" | sed 's/^/    /'; } >> "$out/$lane"
  fi
}

# The tests skip what they need a server for when it is not there: not here.
psql "$SECMAIL_TEST_PG" -qtc 'select 1' > /dev/null || { echo "GATE: no PostgreSQL"; exit 2; }
redis-cli -u "$SECMAIL_TEST_REDIS" ping > /dev/null || { echo "GATE: no Redis"; exit 2; }

( lane quick; cd rust
  check "fmt" cargo fmt --check
  check "audit" cargo audit --deny unsound
  check "audit (fuzz)" cargo audit --deny unsound --file fuzz/Cargo.lock ) &
( lane debug; cd rust
  check "clippy" cargo clippy --locked --all-targets -- -D warnings
  check "tests" cargo test --locked -q ) &
( lane release; cd rust
  check "release build" cargo build --locked --release
  check "release tests build" cargo test --locked --release --no-run ) &
( lane analyzer
  if [ -z "${SKIP_ANALYZER:-}" ]; then
    check "analyzer gofmt" bash -c 'l=$(gofmt -l analyzer) && test -z "$l"'
  fi ) &
wait
# Alone: these measure time and memory.
( lane measured; cd rust
  check "release tests" cargo test --locked --release -q -- --test-threads=2
  check "live check" python3 ../scripts/live-check.py "$CARGO_TARGET_DIR/release/secmail" )

cat "$out"/{quick,debug,release,analyzer,measured}
n=$(cat "$out"/{quick,debug,release,analyzer,measured} | grep -c '^FAIL ')
echo "GATE: $n failure(s)"
[ "$n" -eq 0 ]
