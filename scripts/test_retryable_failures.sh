#!/bin/sh
# Tests scripts/retryable_failures.sh on hand written `go test -v` logs.
set -eu

cd "$(dirname "$0")/.."

log="$(mktemp)"
trap 'rm -f "$log"' EXIT

# expect NAME WANT: the log on stdin gives WANT ("refused" or the tests to retry)
expect() {
  cat >"$log"
  got="$(scripts/retryable_failures.sh "$log" 2>/dev/null | paste -sd' ' -)" || true
  [ -n "$got" ] || got=refused
  if [ "$got" != "$2" ]; then
    echo "FAIL: $1: expected '$2', got '$got'"
    exit 1
  fi
}

expect "a collision" TestA <<'LOG'
=== RUN   TestA
    a_test.go:10: failed to save: username: Value must be unique.
--- FAIL: TestA (0.10s)
FAIL
LOG

expect "a collision in a subtest, interleaved with another test" "TestA TestC" <<'LOG'
=== RUN   TestA
=== RUN   TestA/one
=== PAUSE TestA/one
=== RUN   TestB
=== CONT  TestA/one
    a_test.go:10: username: Value must be unique.
=== NAME  TestB
    b_test.go:3: fine
--- PASS: TestB (0.10s)
--- FAIL: TestA (0.10s)
    --- FAIL: TestA/one (0.10s)
=== RUN   TestC
    c_test.go:10: username: Value must be unique.
--- FAIL: TestC (0.10s)
LOG

expect "another failure" refused <<'LOG'
=== RUN   TestA
    a_test.go:10: expected 1, got 2
--- FAIL: TestA (0.10s)
LOG

expect "a collision next to another failure" refused <<'LOG'
=== RUN   TestA
    a_test.go:10: username: Value must be unique.
--- FAIL: TestA (0.10s)
=== RUN   TestB
    b_test.go:10: expected 1, got 2
--- FAIL: TestB (0.10s)
LOG

expect "a collision that only a passing test logged" refused <<'LOG'
=== RUN   TestA
    a_test.go:10: username: Value must be unique.
--- PASS: TestA (0.10s)
=== RUN   TestB
    b_test.go:10: expected 1, got 2
--- FAIL: TestB (0.10s)
LOG

expect "a build failure" refused <<'LOG'
FAIL	github.com/doodlemania2/claviger/core [build failed]
LOG

echo "retryable_failures: ok"
