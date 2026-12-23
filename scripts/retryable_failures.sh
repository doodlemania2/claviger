#!/bin/sh
# Prints the failed top-level tests of a `go test -v` log, one per line, when every
# failure in it is the username collision of the test fixture (it draws five digit
# usernames, so two users of one test can get the same one). Exit status 1, with the
# failures that are something else on stderr, when the log may not be retried.
#
#   scripts/retryable_failures.sh go-test.log
set -eu

awk '
  # with -v every message follows a marker line that names its test
  /^=== (RUN|CONT|NAME|PAUSE) / { current = $3; next }
  /^[[:space:]]*--- (PASS|FAIL|SKIP): / {
    current = $3
    if ($2 == "FAIL:") { failed[$3] = 1; order[++n] = $3 }
    next
  }
  /^panic:/ { print "a panic" > "/dev/stderr"; bad = 1 }
  /username: Value must be unique/ { collision[current] = 1 }
  END {
    for (i = 1; i <= n; i++) {
      # a parent test fails with its subtests: only the innermost failure counts
      parent = 0
      for (name in failed) if (index(name, order[i] "/") == 1) parent = 1
      if (!parent && !(order[i] in collision)) {
        print "not a username collision: " order[i] > "/dev/stderr"
        bad = 1
      }
    }
    if (n == 0) { print "no failed test in the log (a build failure?)" > "/dev/stderr"; bad = 1 }
    if (bad) exit 1
    for (i = 1; i <= n; i++) {
      split(order[i], path, "/")
      if (!(path[1] in printed)) { print path[1]; printed[path[1]] = 1 }
    }
  }
' "$1"
