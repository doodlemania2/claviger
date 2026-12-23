#!/bin/sh
# Drives entrypoint.sh's single-writer handover (#35, #54) outside a container.
#
# Each "replica" is entrypoint.sh run against a shared temp dir standing in for
# the NFS /pb_data, with a fake claviger that records when it is serving. The
# assertion that matters is OVERLAP: two fake servers running at once is two
# SQLite writers on one volume.
#
# Needs a POSIX sh and util-linux-style flock (`brew install flock dash` on
# macOS). Usage: scripts/test_entrypoint_handover.sh [path-to-old-entrypoint]
# The optional old entrypoint enables T3: the pre-#54 -> #54 transition, or, when
# it already has the #54 ack, a rollout from it and a rollback to it.

# shellcheck disable=SC2015 # the pass/fail helpers always return 0, so `A && pass || fail` is an if/else here
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SH=${TEST_SH:-dash}
command -v "$SH" >/dev/null 2>&1 || SH="sh"
OLD_ENTRYPOINT=${1:-}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/pb-handover.XXXXXX")
FAILS=0

FAKE_PB="$WORK/fake-claviger"
cat > "$FAKE_PB" <<'EOF'
#!/bin/sh
# fake claviger: `serve --dir=X ...` runs until TERM; everything else is a no-op
[ "${1:-}" = "serve" ] || exit 0
for a in "$@"; do case "$a" in --dir=*) dir=${a#--dir=} ;; esac; done
me=$PB_INSTANCE_ID
mkdir -p "$dir/.serving"
echo "$*" > "$dir/.args.$me"
for other in "$dir"/.serving/*; do
    [ -e "$other" ] || continue
    echo "OVERLAP: $me started while $(basename "$other") was serving" >> "$dir/.ledger"
done
: > "$dir/.serving/$me"
echo "start $me" >> "$dir/.ledger"
stop() {
    sleep "${FAKE_PB_STOP_DELAY:-0}"
    rm -f "$dir/.serving/$me"
    echo "stop $me" >> "$dir/.ledger"
    exit 0
}
trap stop TERM INT
while :; do sleep 1 & wait $!; done
EOF
chmod +x "$FAKE_PB"

# A replica started with PATH="$NFS_PATH" NFS_NEG_DIR=dir NFS_NEG_TTL=n sees the
# volume the way a Linux NFS client does (#64): a lookup that found NO file is
# remembered for n seconds (the parent directory's cached attributes, 30 to 60s
# by default), so a file another client creates stays invisible that long. A
# file that exists is read fresh (close-to-open), and an open with O_CREAT,
# `cat <> file`, always goes to the server and so is not modelled here.
NFS_PATH="$WORK/bin-nfs:$PATH"
mkdir -p "$WORK/bin-nfs"
cat > "$WORK/bin-nfs/cat" <<'EOF'
#!/bin/sh
case "${1:-}" in */.pb_handover|*/.pb_handover_ack|*/.pb_owner|*/.pb_released) ;; *) exec /bin/cat "$@" ;; esac
neg="$NFS_NEG_DIR/${1##*/}"
mkdir -p "$NFS_NEG_DIR"
now=$(date +%s)
if [ -f "$neg" ] && [ $((now - $(/bin/cat "$neg"))) -lt "$NFS_NEG_TTL" ]; then exit 1; fi
if [ -e "$1" ]; then rm -f "$neg"; exec /bin/cat "$1"; fi
echo "$now" > "$neg"
exit 1
EOF
chmod +x "$WORK/bin-nfs/cat"

# nfs_script SCRIPT — a copy whose file tests on the state files go through the
# same cache. `[` is a shell builtin, so a PATH shim cannot reach it, and a poll
# with `[ -f file ]` would otherwise see new files at once.
nfs_script() {
    out="$WORK/nfs-$(basename "$1")"
    {
        cat <<'EOF'
#!/usr/bin/env sh
nfs_test() { # -e|-f|-s FILE ]
    case "$2" in
        */.pb_handover|*/.pb_handover_ack|*/.pb_owner|*/.pb_released) ;;
        *) test "$1" "$2"; return ;;
    esac
    if [ "$1" = "-s" ]; then [ -n "$(cat "$2" 2>/dev/null)" ]; else cat "$2" >/dev/null 2>&1; fi
}
EOF
        sed 's/\[ \(-[efs]\) "/nfs_test \1 "/g' "$1"
    } > "$out"
    echo "$out"
}

# With PATH="$SLOW_PATH" the outgoing replica needs 3s more between dropping the
# lock and writing the ack: it trims .pb_released in between, which
# full_released_list makes necessary. On NFS that gap is a handful of round
# trips; an incoming replica that looks for the ack inside it finds none, and
# its cache then keeps saying so (#64).
full_released_list() {
    n=0
    while [ "$n" -lt 50 ]; do n=$((n + 1)); echo "retired-$n"; done > "$1/.pb_released"
}
SLOW_PATH="$WORK/bin-slow:$PATH"
mkdir -p "$WORK/bin-slow"
cat > "$WORK/bin-slow/tail" <<EOF
#!/bin/sh
case "\$*" in *.pb_released) sleep 3 ;; esac
exec $(command -v tail) "\$@"
EOF
chmod +x "$WORK/bin-slow/tail"

fail() { echo "  FAIL: $*"; FAILS=$((FAILS + 1)); }
pass() { echo "  ok:   $*"; }

# start_replica DATA ID SCRIPT [VAR=VAL ...] — prints the entrypoint shell pid
start_replica() {
    data=$1 id=$2 script=$3
    shift 3
    env PB_DATA_DIR="$data" PB_BIN="$FAKE_PB" PB_INSTANCE_ID="$id" PB_HANDOVER_POLL=1 \
        OTEL_EXPORTER_OTLP_ENDPOINT= PB_ADMIN_EMAIL= "$@" \
        "$SH" "$script" >> "$data/.console.$id" 2>&1 &
    echo $!
}

serving() { [ -e "$1/.serving/$2" ]; }

# wait_until SECONDS CMD... — poll once a second
wait_until() {
    n=$1
    shift
    while [ "$n" -gt 0 ]; do
        "$@" && return 0
        sleep 1
        n=$((n - 1))
    done
    return 1
}

# Kill a replica's whole process tree at once, the way a container restart would.
# The entrypoint dies first: it must not get to see its server exit.
kill_replica() {
    tree=$(pgrep -P "$1" 2>/dev/null)
    for p in $tree; do tree="$tree $(pgrep -P "$p" 2>/dev/null)"; done
    # shellcheck disable=SC2086 # a list of pids
    kill -KILL "$1" $tree 2>/dev/null
    sleep 1
}

no_overlap() {
    if grep -q OVERLAP "$1/.ledger" 2>/dev/null; then
        fail "$(grep OVERLAP "$1/.ledger")"
    else
        pass "no two writers at any point"
    fi
}

cleanup_scenario() {
    for p in $PIDS; do kill_replica "$p"; done
    PIDS=""
}

NEW="$ROOT/entrypoint.sh"
NFS_NEW=$(nfs_script "$NEW")
A=ca-auth--azd-1000000100-aaaa-aaaaa
B=ca-auth--azd-1000000200-bbbb-bbbbb

echo "T1: new -> new handover, then a liveness restart of the parked replica"
D="$WORK/t1"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW"); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" && pass "A serving" || fail "A never started"
pb=$(start_replica "$D" "$B" "$NEW"); PIDS="$PIDS $pb"
t0=$(date +%s)
wait_until 30 serving "$D" "$B" && pass "B serving after $(( $(date +%s) - t0 ))s" || fail "B never started"
serving "$D" "$A" && fail "A still serving" || pass "A stopped"
grep -q "single writer confirmed" "$D/.console.$B" && pass "B confirmed by ack" || fail "B did not see an ack: $(tail -2 "$D/.console.$B")"
grep -qxF "$A" "$D/.pb_released" && pass "A recorded in .pb_released" || fail "A not recorded as released"
[ "$(cat "$D/.pb_owner")" = "$B" ] && pass "owner is B" || fail "owner is '$(cat "$D/.pb_owner")'"
kill_replica "$pa"
pa=$(start_replica "$D" "$A" "$NEW"); PIDS="$PIDS $pa"
sleep 5
serving "$D" "$A" && fail "zombie A started serving" || pass "restarted A parked instead of serving"
serving "$D" "$B" && pass "B still serving" || fail "B stopped after the zombie restart"
grep -q "already handed /pb_data over" "$D/.console.$A" && pass "zombie guard fired" || fail "no zombie guard message"
grep -q "INFO" "$D/.pb_handover.log" && pass "events recorded durably" || fail "no durable event log"
no_overlap "$D"
cleanup_scenario

echo "T2: outgoing replica takes 35s to release (the NFS flock-backoff window)"
D="$WORK/t2"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW" FAKE_PB_STOP_DELAY=35); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" || fail "A never started"
pb=$(start_replica "$D" "$B" "$NEW"); PIDS="$PIDS $pb"
t0=$(date +%s)
wait_until 70 serving "$D" "$B" && pass "B serving after $(( $(date +%s) - t0 ))s" || fail "B never started"
grep -q "single writer confirmed" "$D/.console.$B" && pass "B confirmed by ack, not by timeout" || fail "B fell back: $(tail -2 "$D/.console.$B")"
no_overlap "$D"
cleanup_scenario

if [ -n "$OLD_ENTRYPOINT" ] && grep -q HANDOVER_ACK "$OLD_ENTRYPOINT"; then
    echo "T3: rollout from the deployed entrypoint, then a rollback to it"
    D="$WORK/t3"; mkdir -p "$D"; PIDS=""
    C=ca-auth--azd-1000000300-cccc-ccccc
    pa=$(start_replica "$D" "$A" "$OLD_ENTRYPOINT"); PIDS="$PIDS $pa"
    wait_until 15 serving "$D" "$A" && pass "old A serving" || fail "old A never started"
    pb=$(start_replica "$D" "$B" "$NEW"); PIDS="$PIDS $pb"
    wait_until 30 serving "$D" "$B" && pass "new B serving" || fail "new B never started"
    pc=$(start_replica "$D" "$C" "$OLD_ENTRYPOINT"); PIDS="$PIDS $pc"
    wait_until 30 serving "$D" "$C" && pass "old C serving" || fail "old C never started"
    [ "$(grep -c "single writer confirmed" "$D/.pb_handover.log")" = "3" ] && ! grep -q WARN "$D/.pb_handover.log" \
        && pass "B and C confirmed by ack" || fail "a mixed-version handover fell back: $(cat "$D/.pb_handover.log")"
    no_overlap "$D"
    cleanup_scenario
elif [ -n "$OLD_ENTRYPOINT" ]; then
    echo "T3: transition — outgoing runs the pre-#54 entrypoint and holds NO lock (prod 2026-09-28)"
    D="$WORK/t3"; mkdir -p "$D"; PIDS=""
    OLD="$WORK/old-entrypoint.sh"
    sed -e "s#/pb_data#$D#g" -e "s#/usr/local/bin/pocketbase#$FAKE_PB#g" -e "s#/usr/local/bin/claviger#$FAKE_PB#g" "$OLD_ENTRYPOINT" > "$OLD"
    # A starts while something else holds the lock, times out, and serves unlocked
    : > "$D/.pb_singlewriter.lock"
    flock -x "$D/.pb_singlewriter.lock" sleep 6 &
    holder=$!
    sleep 1
    pa=$(start_replica "$D" "$A" "$OLD" PB_HANDOVER_TIMEOUT=2); PIDS="$PIDS $pa"
    wait_until 15 serving "$D" "$A" && pass "old A serving without the lock" || fail "old A never started"
    wait "$holder" 2>/dev/null
    pb=$(start_replica "$D" "$B" "$NEW" PB_HANDOVER_TIMEOUT=15); PIDS="$PIDS $pb"
    t0=$(date +%s)
    wait_until 40 serving "$D" "$B" && pass "B serving after $(( $(date +%s) - t0 ))s" || fail "B never started"
    grep -q "never acknowledged" "$D/.console.$B" && pass "B waited out the missing ack (expected once)" || fail "B did not take the no-ack path: $(tail -2 "$D/.console.$B")"
    no_overlap "$D"
    # the old replica, restarted by liveness while parked, asks for the volume back
    kill_replica "$pa"
    pa=$(start_replica "$D" "$A" "$OLD" PB_HANDOVER_TIMEOUT=20); PIDS="$PIDS $pa"
    sleep 6
    serving "$D" "$B" && pass "B kept /pb_data" || fail "B handed the volume to the retired replica"
    serving "$D" "$A" && fail "old zombie A is serving" || pass "old zombie A blocked on B's lock"
    grep -q "ignoring a handover request from '$A'" "$D/.console.$B" && pass "B ignored the stale request" || fail "B did not ignore the stale request"
    no_overlap "$D"
    cleanup_scenario
fi

echo "T4: first start on a fresh volume, then the owner's own container restarts"
D="$WORK/t4"; mkdir -p "$D"; PIDS=""
pb=$(start_replica "$D" "$B" "$NEW"); PIDS="$PIDS $pb"
wait_until 5 serving "$D" "$B" && pass "B took a fresh volume without waiting" || fail "B waited on a fresh volume"
kill_replica "$pb"; rm -f "$D/.serving/$B"
t0=$(date +%s)
pb=$(start_replica "$D" "$B" "$NEW"); PIDS="$PIDS $pb"
wait_until 15 serving "$D" "$B" && pass "B back after $(( $(date +%s) - t0 ))s without waiting for an ack" || fail "B did not come back"
no_overlap "$D"
cleanup_scenario

echo "T5: PB_HANDOVER_TIMEOUT=0 disables the mechanism (kill switch) even with the lock held"
D="$WORK/t5"; mkdir -p "$D"; PIDS=""
: > "$D/.pb_singlewriter.lock"
flock -x "$D/.pb_singlewriter.lock" sleep 20 &
holder=$!
sleep 1
pa=$(start_replica "$D" "$A" "$NEW" PB_HANDOVER_TIMEOUT=0); PIDS="$PIDS $pa"
wait_until 5 serving "$D" "$A" && pass "A served immediately" || fail "A did not start with the mechanism disabled"
grep -q "single-writer handover disabled" "$D/.console.$A" && pass "disabled warning logged" || fail "no disabled warning: $(tail -2 "$D/.console.$A")"
[ -e "$D/.pb_owner" ] || [ -e "$D/.pb_handover" ] && fail "handover files were written" || pass "no owner or request files written"
kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null
cleanup_scenario

echo "T6: flock missing -> request is still written, WARN logged, replica starts anyway"
D="$WORK/t6"; mkdir -p "$D"; PIDS=""
# A PATH with the tools entrypoint.sh needs and no flock.
NOFLOCK="$WORK/bin-noflock"; mkdir -p "$NOFLOCK"
for tool in cat grep tail mv rm date hostname sleep mkdir touch kill tr sed basename wget wc; do
    src=$(command -v "$tool" 2>/dev/null) && [ -x "$src" ] && ln -sf "$src" "$NOFLOCK/$tool"
done
SH_ABS=$(command -v "$SH")
# env resolves the shell through the new PATH, so hand it an absolute path
SH_SAVED=$SH; SH=$SH_ABS
pa=$(start_replica "$D" "$A" "$NEW" PATH="$NOFLOCK")
SH=$SH_SAVED
PIDS="$PIDS $pa"
wait_until 10 serving "$D" "$A" && pass "A started without flock" || fail "A never started: $(tail -3 "$D/.console.$A")"
grep -q "flock not found" "$D/.console.$A" && pass "flock-not-found WARN on console" || fail "no flock warning: $(tail -3 "$D/.console.$A")"
grep -q "WARN.*flock not found" "$D/.pb_handover.log" && pass "WARN recorded durably" || fail "WARN not in the event log"
no_overlap "$D"
cleanup_scenario

echo "T7: lock file uncreatable -> WARN, replica starts anyway"
D="$WORK/t7"; mkdir -p "$D"; PIDS=""
ln -s /nonexistent-dir/lock "$D/.pb_singlewriter.lock" # dangling: touch fails even as root
pa=$(start_replica "$D" "$A" "$NEW"); PIDS="$PIDS $pa"
wait_until 10 serving "$D" "$A" && pass "A started without a lock file" || fail "A never started: $(tail -3 "$D/.console.$A")"
grep -q "cannot create .*pb_singlewriter.lock" "$D/.console.$A" && pass "uncreatable-lock WARN logged" || fail "no lock warning: $(tail -3 "$D/.console.$A")"
cleanup_scenario

echo "T8: fail-open timeout — lock held by a process that never lets go, no watcher"
D="$WORK/t8"; mkdir -p "$D"; PIDS=""
: > "$D/.pb_singlewriter.lock"
echo "some-other-replica" > "$D/.pb_owner"
flock -x "$D/.pb_singlewriter.lock" sleep 25 &
holder=$!
sleep 1
pb=$(start_replica "$D" "$B" "$NEW" PB_HANDOVER_TIMEOUT=4); PIDS="$PIDS $pb"
t0=$(date +%s)
wait_until 15 serving "$D" "$B" && pass "B started anyway after $(( $(date +%s) - t0 ))s" || fail "B never started (timeout is fatal?): $(tail -3 "$D/.console.$B")"
grep -q "no handover after 4s" "$D/.console.$B" && pass "fail-open WARN logged" || fail "no fail-open WARN: $(tail -3 "$D/.console.$B")"
kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null
cleanup_scenario

echo "T9: self-id guard — a request carrying our own id is ignored"
D="$WORK/t9"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW"); PIDS="$PIDS $pa"
wait_until 10 serving "$D" "$A" || fail "A never started"
echo "$A" > "$D/.pb_handover"
sleep 4
serving "$D" "$A" && pass "A kept serving its own request" || fail "A released the volume to itself"
grep -q "handover requested" "$D/.console.$A" && fail "A answered its own request" || pass "request not answered"
cleanup_scenario

echo "T10: invalid PB_ADMIN_EMAIL skips the superuser bootstrap and still serves"
D="$WORK/t10"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW" PB_ADMIN_EMAIL=not-an-email PB_ADMIN_PASSWORD=pw); PIDS="$PIDS $pa"
wait_until 10 serving "$D" "$A" && pass "A serving" || fail "A never started"
grep -q "is not a valid email; skipping superuser bootstrap" "$D/.console.$A" && pass "bootstrap skipped with a warning" || fail "no skip warning: $(tail -3 "$D/.console.$A")"
cleanup_scenario

echo "T11: multi-replica on PostgreSQL (#106 M7) — no handover, replicas overlap on purpose"
D="$WORK/t11"; mkdir -p "$D"; PIDS=""
MR="CLAVIGER_DB_URL=postgres://u:p@127.0.0.1:1/db CLAVIGER_MULTI_REPLICA=true"
# shellcheck disable=SC2086 # MR is a list of VAR=VAL words
pa=$(start_replica "$D" "$A" "$NEW" $MR); PIDS="$PIDS $pa"
wait_until 10 serving "$D" "$A" && pass "A serving" || fail "A never started"
t0=$(date +%s)
# shellcheck disable=SC2086
pb=$(start_replica "$D" "$B" "$NEW" $MR); PIDS="$PIDS $pb"
wait_until 10 serving "$D" "$B" && pass "B serving after $(( $(date +%s) - t0 ))s (no wait for A)" || fail "B never started: $(tail -3 "$D/.console.$B")"
sleep 3
serving "$D" "$A" && pass "A kept serving next to B" || fail "A was asked to leave"
grep -q "skipping the single-writer handover" "$D/.console.$B" && pass "skip logged" || fail "no skip message: $(tail -3 "$D/.console.$B")"
for f in .pb_handover .pb_handover_ack .pb_owner .pb_released .pb_singlewriter.lock; do
    [ -e "$D/$f" ] && fail "handover state $f was created" || true
done
[ -e "$D/.pb_handover" ] || pass "no handover files"
cleanup_scenario

echo "T12: a single replica on PostgreSQL (multi-replica off) still hands over"
D="$WORK/t12"; mkdir -p "$D"; PIDS=""
PG="CLAVIGER_DB_URL=postgres://u:p@127.0.0.1:1/db CLAVIGER_MULTI_REPLICA=false"
# shellcheck disable=SC2086
pa=$(start_replica "$D" "$A" "$NEW" $PG); PIDS="$PIDS $pa"
wait_until 10 serving "$D" "$A" || fail "A never started"
# shellcheck disable=SC2086
pb=$(start_replica "$D" "$B" "$NEW" $PG); PIDS="$PIDS $pb"
wait_until 30 serving "$D" "$B" && pass "B serving" || fail "B never started"
serving "$D" "$A" && fail "A still serving (the handover was skipped)" || pass "A stopped: handover unchanged"
no_overlap "$D"
cleanup_scenario

echo "T13: CLAVIGER_HANDOVER=binary (#72) — the shell handover is skipped and the binary is asked to do it"
D="$WORK/t13"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW" CLAVIGER_HANDOVER=binary); PIDS="$PIDS $pa"
wait_until 10 serving "$D" "$A" && pass "A serving" || fail "A never started: $(tail -3 "$D/.console.$A")"
grep -q -- "--handover" "$D/.args.$A" && pass "serve was passed --handover" || fail "no --handover in: $(cat "$D/.args.$A" 2>/dev/null)"
grep -q "done by the binary" "$D/.console.$A" && pass "shell handover skipped" || fail "shell handover ran: $(tail -3 "$D/.console.$A")"
[ -e "$D/.pb_owner" ] || [ -e "$D/.pb_handover" ] || [ -e "$D/.pb_singlewriter.lock" ] && fail "the shell wrote handover state" || pass "no handover state written by the shell"
cleanup_scenario

echo "T14: CLAVIGER_HANDOVER=binary with Litestream keeps the shell handover"
D="$WORK/t14"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW" CLAVIGER_HANDOVER=binary LITESTREAM_REPLICA_URL=file:///nonexistent/replica); PIDS="$PIDS $pa"
wait_until 10 serving "$D" "$A" && pass "A serving" || fail "A never started: $(tail -3 "$D/.console.$A")"
grep -q -- "--handover" "$D/.args.$A" && fail "--handover passed alongside Litestream" || pass "no --handover"
grep -q "using the shell handover" "$D/.console.$A" && pass "fallback WARN logged" || fail "no fallback WARN: $(tail -3 "$D/.console.$A")"
[ -e "$D/.pb_owner" ] && pass "shell handover took the volume" || fail "shell handover did not run"
cleanup_scenario

# handed_over DATA ID MAX — ID took the volume by proof, without a WARN, within MAX seconds
handed_over() {
    n=$(sed -n 's/.*ours after \([0-9]*\)s — single writer confirmed.*/\1/p' "$1/.console.$2" | tail -1)
    if [ -n "$n" ] && [ "$n" -le "$3" ]; then pass "confirmed after ${n}s"; else fail "not confirmed within ${3}s: $(tail -1 "$1/.console.$2")"; fi
    if grep -q WARN "$1/.pb_handover.log"; then fail "$(grep WARN "$1/.pb_handover.log")"; else pass "no WARN"; fi
}

echo "T15: the incoming replica looks between the lock release and the ack, and its NFS cache then hides the ack (#64, prod 2026-09-28)"
D="$WORK/t15"; mkdir -p "$D"; PIDS=""
full_released_list "$D"
pa=$(start_replica "$D" "$A" "$NEW" PATH="$SLOW_PATH"); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" || fail "A never started"
pb=$(start_replica "$D" "$B" "$NFS_NEW" PB_HANDOVER_TIMEOUT=15 PATH="$NFS_PATH" NFS_NEG_DIR="$WORK/neg15b" NFS_NEG_TTL=60); PIDS="$PIDS $pb"
wait_until 40 serving "$D" "$B" && pass "B serving" || fail "B never started"
handed_over "$D" "$B" 10
trimmed() { [ "$(grep -c . "$D/.pb_released")" = "50" ] && grep -qxF "$A" "$D/.pb_released"; }
wait_until 15 trimmed && pass "released list trimmed to 50, A on it" || fail "released list has $(grep -c . "$D/.pb_released") lines"
no_overlap "$D"
cleanup_scenario

echo "T16: the outgoing replica's NFS cache hides the request (#64, prod 2026-10-16)"
D="$WORK/t16"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NFS_NEW" PATH="$NFS_PATH" NFS_NEG_DIR="$WORK/neg16a" NFS_NEG_TTL=60); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" || fail "A never started"
rm -f "$D/.pb_handover" # as a replica from before #64 leaves it
sleep 2 # let A's watcher look for a request and find none
pb=$(start_replica "$D" "$B" "$NEW" PB_HANDOVER_TIMEOUT=15); PIDS="$PIDS $pb"
wait_until 40 serving "$D" "$B" && pass "B serving" || fail "B never started"
handed_over "$D" "$B" 10
no_overlap "$D"
cleanup_scenario

echo "T17: the previous owner released for a replica that then died (#64, prod 2026-10-12)"
D="$WORK/t17"; mkdir -p "$D"; PIDS=""
C=ca-auth--azd-1000000200-bbbb-ccccc # platform replacement: same revision as B
pa=$(start_replica "$D" "$A" "$NEW"); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" || fail "A never started"
echo "$B" > "$D/.pb_handover" # B asks and is never seen again
wait_until 15 grep -q "released to '$B'" "$D/.pb_handover.log" && pass "A released for B and parked" || fail "A did not release"
pc=$(start_replica "$D" "$C" "$NEW" PB_HANDOVER_TIMEOUT=12); PIDS="$PIDS $pc"
wait_until 30 serving "$D" "$C" && pass "C serving" || fail "C never started"
handed_over "$D" "$C" 3
no_overlap "$D"
cleanup_scenario

echo "T18: the previous owner was stopped cleanly by the platform before anyone asked"
D="$WORK/t18"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW"); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" || fail "A never started"
kill -TERM "$pa"
wait_until 15 grep -q "shutdown complete" "$D/.console.$A" && pass "A stopped" || fail "A did not stop"
pb=$(start_replica "$D" "$B" "$NEW" PB_HANDOVER_TIMEOUT=12); PIDS="$PIDS $pb"
wait_until 30 serving "$D" "$B" && pass "B serving" || fail "B never started"
handed_over "$D" "$B" 3
no_overlap "$D"
cleanup_scenario

echo "T19: the previous owner stops cleanly while the incoming replica already waits"
D="$WORK/t19"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW" PB_HANDOVER_POLL=60); PIDS="$PIDS $pa" # never looks at the request
wait_until 15 serving "$D" "$A" || fail "A never started"
sleep 1
pb=$(start_replica "$D" "$B" "$NEW" PB_HANDOVER_TIMEOUT=20); PIDS="$PIDS $pb"
sleep 3
serving "$D" "$B" && fail "B started next to A" || pass "B waits"
kill -TERM "$pa"
wait_until 30 serving "$D" "$B" && pass "B serving" || fail "B never started"
handed_over "$D" "$B" 10
no_overlap "$D"
cleanup_scenario

echo "T20: a previous owner that was killed proves nothing: still the full wait and the WARN"
D="$WORK/t20"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW"); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" || fail "A never started"
kill_replica "$pa"; rm -f "$D/.serving/$A"
pb=$(start_replica "$D" "$B" "$NEW" PB_HANDOVER_TIMEOUT=5); PIDS="$PIDS $pb"
wait_until 20 serving "$D" "$B" && pass "B started anyway" || fail "B never started (fail-open broken)"
grep -q "lock held, but the previous replica ($A) never acknowledged within 5s" "$D/.console.$B" && pass "WARN text unchanged" || fail "no WARN: $(tail -1 "$D/.console.$B")"
cleanup_scenario

echo "T21: a clean stop is no proof once a replica without the lock has served since"
D="$WORK/t21"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW"); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" || fail "A never started"
kill -TERM "$pa"
wait_until 15 grep -q "shutdown complete" "$D/.console.$A" || fail "A did not stop"
C=ca-auth--azd-1000000300-cccc-ccccc
pb=$(start_replica "$D" "$B" "$NEW" PB_HANDOVER_TIMEOUT=0 FAKE_PB_STOP_DELAY=3); PIDS="$PIDS $pb"
wait_until 15 serving "$D" "$B" && pass "B serving with the kill switch on" || fail "B never started"
pc=$(start_replica "$D" "$C" "$NEW" PB_HANDOVER_TIMEOUT=20); PIDS="$PIDS $pc"
wait_until 30 serving "$D" "$C" && pass "C serving" || fail "C never started"
no_overlap "$D"
cleanup_scenario

echo "T22: a waiter whose request was cleared before the owner saw it asks again"
D="$WORK/t22"; mkdir -p "$D"; PIDS=""
pa=$(start_replica "$D" "$A" "$NEW" PB_HANDOVER_POLL=8); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" || fail "A never started"
sleep 1 # A has just looked
pb=$(start_replica "$D" "$B" "$NEW" PB_HANDOVER_TIMEOUT=20); PIDS="$PIDS $pb"
wait_until 5 grep -qxF "$B" "$D/.pb_handover" || fail "B did not ask"
: > "$D/.pb_handover" # what a replica that took over in between does
wait_until 40 serving "$D" "$B" && pass "B serving" || fail "B never started"
handed_over "$D" "$B" 18
no_overlap "$D"
cleanup_scenario

echo "T23: two replicas wait at once; the one whose request was overwritten asks again"
D="$WORK/t23"; mkdir -p "$D"; PIDS=""
C=ca-auth--azd-1000000200-bbbb-ccccc # same revision as B, so neither is stale to the other
pa=$(start_replica "$D" "$A" "$NEW" PB_HANDOVER_POLL=6); PIDS="$PIDS $pa"
wait_until 15 serving "$D" "$A" || fail "A never started"
sleep 1 # A has just looked, so both requests are written before it looks again
pb=$(start_replica "$D" "$B" "$NEW" PB_HANDOVER_TIMEOUT=30); PIDS="$PIDS $pb"
pc=$(start_replica "$D" "$C" "$NEW" PB_HANDOVER_TIMEOUT=30); PIDS="$PIDS $pc"
confirmed_twice() { [ "$(grep "$B\|$C" "$D/.pb_handover.log" | grep -c "single writer confirmed")" = "2" ]; }
wait_until 50 confirmed_twice && pass "both took the volume in turn, by proof" || fail "a waiter fell back: $(cat "$D/.pb_handover.log")"
sleep 4
[ "$(grep -c "handover requested" "$D/.pb_handover.log")" = "2" ] && pass "two handovers, no ping-pong" || fail "$(grep "handover requested" "$D/.pb_handover.log")"
grep -q WARN "$D/.pb_handover.log" && fail "$(grep WARN "$D/.pb_handover.log")" || pass "no WARN"
no_overlap "$D"
cleanup_scenario

echo
if [ "$FAILS" -eq 0 ]; then
    echo "PASS (work dir $WORK)"
    rm -rf "$WORK"
else
    echo "$FAILS FAILURE(S) — consoles and ledgers kept in $WORK"
    exit 1
fi
