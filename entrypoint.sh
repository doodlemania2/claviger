#!/usr/bin/env sh
set -e

# Default host and port (can be overridden with PB_HOST and PB_PORT environment variables)
HOST=${PB_HOST:-0.0.0.0}
PORT=${PB_PORT:-8090}

# The data dir and binary are overridable only so scripts/test_entrypoint_handover.sh
# can drive this file outside a container. Production uses the defaults.
DATA_DIR=${PB_DATA_DIR:-/pb_data}
PB_BIN=${PB_BIN:-/usr/local/bin/claviger}

# Opt-in settings encryption. Claviger/PocketBase takes the NAME of the env var
# that holds a 32-character key (global flag --encryptionEnv), never the key
# itself. The flag is passed only when PB_ENCRYPTION_KEY is set and non-empty,
# so without it behaviour is exactly as before. It must reach every command that
# opens the settings (serve, superuser, migrate, ...). ENC_ARG is one
# whitespace-free word, expanded unquoted on purpose. See check_encryption_key.
ENC_ARG=""
if [ -n "${PB_ENCRYPTION_KEY:-}" ]; then
    ENC_ARG="--encryptionEnv=PB_ENCRYPTION_KEY"
fi

# In-binary single-writer handover (#72). CLAVIGER_HANDOVER=binary makes
# `claviger serve --handover` do what acquire_single_writer and the watcher below
# do (tools/handover, same files, same env knobs, same event text), and this
# script skips its own handover. The shell handover stays the default until the
# binary one has run in production; deleting it is the follow-up to #72.
#
# Litestream is the one thing that cannot move yet: its restore and replicate
# steps run in this script and must come AFTER the handover, which the binary
# now does later than they would run. Such a deployment keeps the shell handover.
BINARY_HANDOVER=0
case "${CLAVIGER_HANDOVER:-}" in
    binary|1|true|TRUE|True)
        if [ -n "${LITESTREAM_REPLICA_URL:-}" ]; then
            echo "[entrypoint] WARN: CLAVIGER_HANDOVER=binary is ignored while LITESTREAM_REPLICA_URL is set; using the shell handover."
        else
            BINARY_HANDOVER=1
            CLAVIGER_HANDOVER_ARG="--handover"
        fi
        ;;
esac

# Default serve command arguments
DEFAULT_SERVE_ARGS="serve --http=${HOST}:${PORT} --dir=${DATA_DIR} --publicDir=/pb_public --hooksDir=/pb_hooks${ENC_ARG:+ $ENC_ARG}${CLAVIGER_HANDOVER_ARG:+ $CLAVIGER_HANDOVER_ARG}"

LITESTREAM_PID=""
PB_PID=""
WATCHER_PID=""

# Single-writer handover across a rollout — see acquire_single_writer() for why.
SINGLE_WRITER_LOCK=$DATA_DIR/.pb_singlewriter.lock
# incoming -> outgoing: "please let go", carrying the requester's id
HANDOVER_FILE=$DATA_DIR/.pb_handover
# outgoing -> incoming: "I have let go", carrying the id it let go FOR
HANDOVER_ACK=$DATA_DIR/.pb_handover_ack
# the id of the replica that currently owns /pb_data
OWNER_FILE=$DATA_DIR/.pb_owner
# ids of replicas that have handed over; they must never serve again
RELEASED_FILE=$DATA_DIR/.pb_released
# durable record of every handover event (#54) — console logs are not retained
EVENT_LOG=$DATA_DIR/.pb_handover.log
# how the watcher tells the main shell who asked (container-local, not shared)
REQUESTER_NOTE=/tmp/.pb_handover_requester
# How long an incoming replica waits for the outgoing one to let go. The normal
# wait is a poll interval plus a graceful drain, a few seconds; this only
# bounds the pathological case. Set PB_HANDOVER_TIMEOUT=0 to disable the whole
# mechanism. Before raising it, check the platform's startup probe budget: a
# container that is killed while it still waits never gets to fail open. See
# docs/handover.md.
HANDOVER_TIMEOUT=${PB_HANDOVER_TIMEOUT:-60}
HANDOVER_POLL=${PB_HANDOVER_POLL:-2}
# Identifies this REPLICA to the other one. The container hostname is the pod
# name, which is stable across a container restart inside the same replica —
# that is deliberate, see start_handover_watcher and the zombie guard.
INSTANCE_ID="${PB_INSTANCE_ID:-$(hostname 2>/dev/null || echo unknown)}"
# 1 once acquire_single_writer proved this replica to be the only writer
CONFIRMED=0

# Several replicas on PostgreSQL (#106 M7). The handover exists because two
# replicas must never write one SQLite file on the shared volume. With the data
# database on PostgreSQL and CLAVIGER_MULTI_REPLICA on, replicas are meant to
# overlap during a rollout (the database coordinates them), and the volume only
# holds a per-replica auxiliary.db, so there is nothing to hand over and a
# blocking wait would only slow every rollout. Anything else, including a
# single replica on PostgreSQL, keeps the handover exactly as it was.
multi_replica_on_postgres() {
    case "${CLAVIGER_DB_URL:-}" in
        postgres://*|postgresql://*) ;;
        *) return 1 ;;
    esac
    case "${CLAVIGER_MULTI_REPLICA:-}" in
        1|t|T|true|TRUE|True) return 0 ;;
    esac
    return 1
}

# ---------------------------------------------------------------------------
# Durable handover events (#54)
# ---------------------------------------------------------------------------
# The Container Apps environment keeps no console logs, so the #35 alarm used
# to exist only for whoever happened to be tailing the stream during a deploy.
# Every handover event is now appended to $EVENT_LOG on the volume, and WARNs
# are also exported to the OTLP collector, where they can be alerted on.

# Keep only the last N lines of a file, once it has more. In place, never by a
# rename: the other replica reads these files over NFS (#64). Best-effort: the
# event log and the released list must never be what stops a replica from
# starting.
trim_file() {
    lines=$({ wc -l < "$1"; } 2>/dev/null) || return 0
    [ "${lines:-0}" -gt "$2" ] 2>/dev/null || return 0
    kept=$(tail -n "$2" "$1" 2>/dev/null) && [ -n "$kept" ] || return 0
    { printf '%s\n' "$kept" > "$1"; } 2>/dev/null || true
    return 0
}

# event LEVEL MESSAGE — console, the durable log, and (WARN only) OTLP.
event() {
    echo "[entrypoint] $2"
    printf '%s %s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$INSTANCE_ID" "$1" "$2" >> "$EVENT_LOG" 2>/dev/null || true
    trim_file "$EVENT_LOG" 500
    if [ "$1" = "WARN" ]; then
        otlp_event "$2"
    fi
    return 0
}

# Export one WARN log record to the OTLP collector PocketBase already uses,
# over OTLP/HTTP JSON. Fire-and-forget with a short timeout: telemetry must
# never delay or block the handover.
otlp_event() {
    endpoint=${OTEL_EXPORTER_OTLP_LOGS_ENDPOINT:-}
    if [ -z "$endpoint" ] && [ -n "${OTEL_EXPORTER_OTLP_ENDPOINT:-}" ]; then
        endpoint="${OTEL_EXPORTER_OTLP_ENDPOINT%/}/v1/logs"
    fi
    [ -n "$endpoint" ] || return 0
    command -v wget >/dev/null 2>&1 || return 0

    # the message and ids are ours, but keep the JSON valid whatever they hold
    # shellcheck disable=SC1003 # intentional: tr deletes a double quote and a literal backslash
    msg=$(printf '%s' "$1" | tr -d '"\\')
    now_ns="$(date +%s)000000000"

    # OTEL_RESOURCE_ATTRIBUTES is k=v,k=v — the same resource PocketBase reports
    res=""
    has_name=0
    old_ifs=$IFS
    IFS=','
    for kv in ${OTEL_RESOURCE_ATTRIBUTES:-}; do
        k=$(printf '%s' "${kv%%=*}" | tr -d '"\\ ')
        # shellcheck disable=SC1003 # intentional: tr deletes a double quote and a literal backslash
        v=$(printf '%s' "${kv#*=}" | tr -d '"\\')
        [ -n "$k" ] || continue
        if [ "$k" = "service.name" ]; then has_name=1; fi
        res="${res:+$res,}{\"key\":\"$k\",\"value\":{\"stringValue\":\"$v\"}}"
    done
    IFS=$old_ifs
    if [ "$has_name" = "0" ]; then
        res="{\"key\":\"service.name\",\"value\":{\"stringValue\":\"claviger\"}}${res:+,$res}"
    fi

    body="{\"resourceLogs\":[{\"resource\":{\"attributes\":[$res]},\"scopeLogs\":[{\"scope\":{\"name\":\"entrypoint.sh\"},\"logRecords\":[{\"timeUnixNano\":\"$now_ns\",\"severityNumber\":13,\"severityText\":\"WARN\",\"body\":{\"stringValue\":\"[entrypoint] $msg\"},\"attributes\":[{\"key\":\"instance\",\"value\":{\"stringValue\":\"$INSTANCE_ID\"}},{\"key\":\"source\",\"value\":{\"stringValue\":\"single-writer-handover\"}}]}]}]}]}"

    # OTEL_EXPORTER_OTLP_HEADERS is k=v,k=v with URL-encoded values (the spec);
    # decode the few escapes an auth header can carry. Never echo these.
    set -- --header="Content-Type: application/json"
    IFS=','
    for kv in ${OTEL_EXPORTER_OTLP_HEADERS:-}; do
        k=${kv%%=*}
        v=$(printf '%s' "${kv#*=}" | sed 's/%20/ /g; s/%3D/=/g; s/%3d/=/g; s/%2C/,/g; s/%2c/,/g; s/%3A/:/g; s/%3a/:/g')
        [ -n "$k" ] && set -- "$@" --header="$k: $v"
    done
    IFS=$old_ifs

    (wget -q -T 5 -t 1 -O /dev/null "$@" --post-data="$body" "$endpoint" >/dev/null 2>&1 || true) &
    return 0
}

# ---------------------------------------------------------------------------
# Handover state files on NFS (#64)
# ---------------------------------------------------------------------------
# A Linux NFS client answers a lookup of a file it has seen MISSING from its
# cache until the directory's cached attributes expire (acdirmin/acdirmax, 30 to
# 60 seconds by default), so polling for a file the other replica will create
# can miss it for up to a minute. Opening a file that exists always asks the
# server (close-to-open consistency). Hence: read with fresh_read, write in
# place, clear by truncating, and never rm or mv these files. tools/handover
# follows the same rules (state.go).

# Print a state file as the server has it now. `<>` opens with O_CREAT, which
# always reaches the server and leaves an (empty) file behind.
fresh_read() {
    { cat <> "$1"; } 2>/dev/null || true
}

write_state() {
    { printf '%s\n' "$2" > "$1"; } 2>/dev/null
}

# Truncate. printf, not `:`, because a failed redirection on a special builtin
# would exit the shell.
clear_state() {
    { printf '' > "$1"; } 2>/dev/null || true
}

# True when the recorded owner has provably stopped writing: it handed the
# volume over (perhaps to a replica that died before serving, 2026-10-12), or it
# was stopped cleanly. Both are recorded only after claviger has exited.
owner_is_gone() {
    recorded=$(fresh_read "$OWNER_FILE")
    case "$recorded" in
        '') return 1 ;;
        stopped:*) return 0 ;;
    esac
    fresh_read "$RELEASED_FILE" | grep -qxF "$recorded" 2>/dev/null
}

# For a replica that will serve without taking the lock or recording itself:
# what .pb_owner says about an earlier one proves nothing to the next replica.
forget_owner() {
    recorded=$(cat "$OWNER_FILE" 2>/dev/null || true)
    if [ -n "$recorded" ] && [ "$recorded" != "$INSTANCE_ID" ]; then
        clear_state "$OWNER_FILE"
    fi
}

# Record a clean stop, once claviger and litestream have exited, so the next
# replica needs only the lock and does not wait for an ack nobody is left to
# write. Only for a confirmed single writer that is still the recorded owner:
# after a fail-open start another writer could be running.
mark_stopped() {
    [ "$CONFIRMED" = "1" ] || return 0
    if [ -n "$PB_PID" ] && kill -0 "$PB_PID" 2>/dev/null; then return 0; fi
    [ "$(fresh_read "$OWNER_FILE")" = "$INSTANCE_ID" ] || return 0
    write_state "$OWNER_FILE" "stopped:$INSTANCE_ID" || true
}

# ---------------------------------------------------------------------------
# Graceful shutdown
# ---------------------------------------------------------------------------
# Drain PocketBase first so in-flight HTTP requests complete and SQLite WAL is
# checkpointed, THEN signal Litestream so it can replicate the final WAL frames
# to the blob replica before exiting. The Container App must set
# terminationGracePeriodSeconds high enough (>= 60s) for this to run to
# completion.
shutdown() {
    echo "[entrypoint] received shutdown signal — stopping claviger + litestream..."
    if [ -n "$WATCHER_PID" ]; then
        kill -TERM "$WATCHER_PID" 2>/dev/null || true
    fi
    if [ -n "$PB_PID" ]; then
        kill -TERM "$PB_PID" 2>/dev/null || true
        wait "$PB_PID" 2>/dev/null || true
    fi
    if [ -n "$LITESTREAM_PID" ]; then
        kill -TERM "$LITESTREAM_PID" 2>/dev/null || true
        wait "$LITESTREAM_PID" 2>/dev/null || true
    fi
    mark_stopped
    echo "[entrypoint] shutdown complete."
    exit 0
}
trap shutdown TERM INT

# Sit still until Container Apps drains this replica. Never returns.
#
# Exiting instead looks like a crash, and ACA restarts the container; that
# restart then races the genuine incoming replica for /pb_data (observed
# 2026-09-06 22:49). Health probes fail while parked. Readiness failing is
# correct (traffic belongs to the incoming replica), but LIVENESS failing makes
# ACA restart the container anyway after ~60-90s — which is why a restarted
# container checks $RELEASED_FILE first and parks again (the zombie guard).
park_forever() {
    while :; do
        sleep 3600 &
        wait $! 2>/dev/null || true
    done
}

# Hand /pb_data to an incoming replica WITHOUT exiting.
handover_release() {
    requester=$(cat "$REQUESTER_NOTE" 2>/dev/null || true)
    echo "[entrypoint] handover: stopping claviger and releasing /pb_data..."
    if [ -n "$PB_PID" ]; then
        kill -TERM "$PB_PID" 2>/dev/null || true
        wait "$PB_PID" 2>/dev/null || true
        PB_PID=""
    fi
    if [ -n "$LITESTREAM_PID" ]; then
        kill -TERM "$LITESTREAM_PID" 2>/dev/null || true
        wait "$LITESTREAM_PID" 2>/dev/null || true
        LITESTREAM_PID=""
    fi
    # Closing fd 9 is what actually releases the single-writer lock.
    exec 9>&- 2>/dev/null || true

    # Record that this replica is done BEFORE acknowledging, so that a
    # liveness restart of this container can never serve again.
    printf '%s\n' "$INSTANCE_ID" >> "$RELEASED_FILE" 2>/dev/null || true
    trim_file "$RELEASED_FILE" 50
    write_state "$HANDOVER_ACK" "$requester" || true

    event INFO "handover: /pb_data released to '$requester'. Parking until this replica is drained."
    park_forever
}
trap handover_release USR1

# ---------------------------------------------------------------------------
# Single-writer handover
# ---------------------------------------------------------------------------
# Azure Container Apps rolls a revision transition: the incoming replica is
# started and made READY before the outgoing one is drained. Two PocketBase
# processes therefore write the same NFS /pb_data for ~40s, which is what
# corrupted auxiliary.db five times (#35). `maxReplicas: 1` does not prevent it
# — that bounds replicas per revision, not across a transition.
#
# The obvious fix does NOT work and must not be reintroduced: having the
# incoming replica block until the outgoing one is drained deadlocks, because
# readiness gates the handover in both directions. ACA will not drain the
# outgoing replica until the incoming one reports ready, and the incoming one
# cannot report ready while it waits. That shipped on 2026-09-06 (b7642f75) and
# was reverted the same day.
#
# So the dependency is inverted — the incoming replica *asks*, and the outgoing
# replica leaves of its own accord rather than waiting to be drained:
#
#   1. incoming writes its id to .pb_handover
#   2. the outgoing replica's watcher reads an id that is not its own (and not
#      a stale one, see is_stale_requester), stops PocketBase, releases the
#      lock, records itself in .pb_released, writes the requester's id to
#      .pb_handover_ack, and parks
#   3. incoming holds the lock AND sees its own id in the ack (or sees that the
#      recorded owner is gone, see owner_is_gone), writes itself to .pb_owner,
#      and starts serving
#
# The ack, not the lock, is the proof (#54). On 2026-09-28 the lock alone
# failed both ways: flock's blocking wait on NFS re-polls with exponential
# backoff (…15s, 31s, 61s), so a release 31-60s in was never seen; and a
# replica that started without the lock left it free, so the next claimant
# would have been handed it while the previous writer was still running.
# Hence non-blocking polls every second, and an explicit ack.
#
# It FAILS OPEN. If the wait expires, the incoming replica starts anyway with a
# loud WARN. A brief overlap is recoverable; a container app that can no
# longer be deployed is not.

# The azd revision epoch embedded in a pod name
# (ca-auth--azd-1790612504-747c78d9f4-98cd2 -> 1790612504), or empty.
revision_epoch() {
    case "$1" in
        *--azd-*) ;;
        *) return 0 ;;
    esac
    n=${1##*--azd-}
    n=${n%%-*}
    case "$n" in
        ''|*[!0-9]*) return 0 ;;
    esac
    printf '%s' "$n"
}

# A request from a replica that has already handed over (a liveness restart of
# a parked container), or from an OLDER azd revision, must never be answered:
# the serving replica would hand the volume back to the one being retired. The
# revision check covers outgoing replicas running the pre-#54 entrypoint, which
# never recorded themselves in .pb_released.
is_stale_requester() {
    if fresh_read "$RELEASED_FILE" | grep -qxF "$1" 2>/dev/null; then
        return 0
    fi
    mine=$(revision_epoch "$INSTANCE_ID")
    theirs=$(revision_epoch "$1")
    if [ -n "$mine" ] && [ -n "$theirs" ] && [ "$theirs" -lt "$mine" ]; then
        return 0
    fi
    return 1
}

request_handover() {
    if write_state "$HANDOVER_FILE" "$INSTANCE_ID"; then
        return 0
    fi
    event WARN "could not write $HANDOVER_FILE; the previous replica will not be asked to leave."
    return 0
}

# Poll for a handover request from a replica that is not us, and hand the main
# shell a USR1 so it releases /pb_data.
start_handover_watcher() {
    if [ "$BINARY_HANDOVER" = "1" ] || multi_replica_on_postgres; then
        return 0
    fi
    (
        # The lock belongs to the main shell and the servers. An orphaned sleep
        # below must not keep it held after they are gone.
        exec 9>&-
        ignored=""
        while :; do
            if [ "$HANDOVER_TIMEOUT" = "0" ]; then
                # the kill switch leaves no handover files behind
                requester=$(cat "$HANDOVER_FILE" 2>/dev/null || true)
            else
                requester=$(fresh_read "$HANDOVER_FILE")
            fi
            # A request carrying our own id is this replica's container
            # restarting, not a new replica. Answering it would hand the
            # volume to ourselves and flap.
            if [ -n "$requester" ] && [ "$requester" != "$INSTANCE_ID" ]; then
                if is_stale_requester "$requester"; then
                    if [ "$requester" != "$ignored" ]; then
                        event WARN "ignoring a handover request from '$requester', a replica that is being retired. This replica keeps /pb_data."
                        ignored=$requester
                    fi
                else
                    event INFO "handover requested by '$requester' — releasing /pb_data."
                    printf '%s\n' "$requester" > "$REQUESTER_NOTE" 2>/dev/null || true
                    kill -USR1 "$MAIN_PID" 2>/dev/null || true
                    exit 0
                fi
            fi
            sleep "$HANDOVER_POLL"
        done
    ) &
    WATCHER_PID=$!
}

acquire_single_writer() {
    if [ "$BINARY_HANDOVER" = "1" ]; then
        echo "[entrypoint] single-writer handover is done by the binary (CLAVIGER_HANDOVER=binary)."
        return 0
    fi

    if multi_replica_on_postgres; then
        forget_owner
        echo "[entrypoint] multi-replica mode on PostgreSQL: skipping the single-writer handover."
        return 0
    fi

    if [ "$HANDOVER_TIMEOUT" = "0" ]; then
        forget_owner
        echo "[entrypoint] WARN: PB_HANDOVER_TIMEOUT=0 — single-writer handover disabled."
        echo "[entrypoint]       Two replicas sharing /pb_data will corrupt SQLite."
        return 0
    fi

    # PocketBase creates --dir itself, but that happens after this runs, and an
    # image started without a mounted volume has no /pb_data at all.
    if ! mkdir -p "$DATA_DIR" 2>/dev/null; then
        echo "[entrypoint] WARN: cannot create $DATA_DIR; skipping single-writer handover."
        return 0
    fi

    # Zombie guard: this replica already handed /pb_data over and has been
    # restarted by its liveness probe while parked. It must never serve again.
    if [ -f "$RELEASED_FILE" ] && grep -qxF "$INSTANCE_ID" "$RELEASED_FILE" 2>/dev/null; then
        event INFO "this replica already handed /pb_data over; parking instead of serving (container restarted while parked)."
        park_forever
    fi

    if ! command -v flock >/dev/null 2>&1; then
        forget_owner
        request_handover
        event WARN "flock not found — cannot confirm the previous replica let go."
        return 0
    fi

    # No lock file yet means no replica has ever run the handover on this
    # volume, so there is no previous owner to wait for (a fresh volume, or a
    # container started without one).
    fresh_volume=0
    [ -e "$SINGLE_WRITER_LOCK" ] || fresh_volume=1

    if ! touch "$SINGLE_WRITER_LOCK" 2>/dev/null; then
        forget_owner
        request_handover
        event WARN "cannot create $SINGLE_WRITER_LOCK; skipping the lock wait."
        return 0
    fi

    # fd 9 stays open for the life of the shell, which is what holds the lock.
    # It is inherited by claviger and litestream, so the lock outlives even a
    # SIGKILL that skips the shutdown trap, and the kernel releases it once the
    # whole process tree is gone.
    exec 9>>"$SINGLE_WRITER_LOCK"

    owner=$(fresh_read "$OWNER_FILE")
    if [ "$fresh_volume" = "1" ]; then
        need_ack=0
        echo "[entrypoint] first start on this volume; taking the lock."
    elif [ "$owner" = "$INSTANCE_ID" ]; then
        # This replica's own container restarting: the previous process is
        # gone with the container, so only the lock is needed, not an ack.
        need_ack=0
        echo "[entrypoint] restarting as the current owner; waiting for the lock (up to ${HANDOVER_TIMEOUT}s)..."
    else
        need_ack=1
        clear_state "$HANDOVER_ACK"
        request_handover
        echo "[entrypoint] waiting for the previous replica (${owner:-unknown}) to release /pb_data (up to ${HANDOVER_TIMEOUT}s)..."
    fi

    locked=0
    proven=0
    waited=0
    unasked=0
    while [ "$waited" -lt "$HANDOVER_TIMEOUT" ]; do
        if [ "$locked" = "0" ] && flock -n -x 9; then
            locked=1
        fi
        if [ "$locked" = "1" ]; then
            if [ "$need_ack" = "0" ] || [ "$(fresh_read "$HANDOVER_ACK")" = "$INSTANCE_ID" ] || owner_is_gone; then
                proven=1
                break
            fi
        elif [ -n "$(fresh_read "$HANDOVER_FILE")" ]; then
            unasked=0
        else
            # Somebody holds the lock and nobody is asking: another incoming
            # replica overwrote our request, took over and cleared its own. Ask
            # again. Only into an EMPTY file, so two waiters cannot keep
            # overwriting each other, and only when it is empty twice in a row,
            # because a write in progress truncates it first.
            unasked=$((unasked + 1))
            if [ "$unasked" -ge 2 ]; then
                write_state "$HANDOVER_FILE" "$INSTANCE_ID" || true
                unasked=0
            fi
        fi
        sleep 1
        waited=$((waited + 1))
    done

    if [ "$proven" = "1" ]; then
        CONFIRMED=1
        event INFO "/pb_data is ours after ${waited}s — single writer confirmed."
    elif [ "$locked" = "1" ]; then
        # After the previous replica's pod died outright, or when it runs the
        # pre-#54 entrypoint, which releases but never acks.
        event WARN "lock held, but the previous replica (${owner:-unknown}) never acknowledged within ${HANDOVER_TIMEOUT}s. Starting — if it was still running, two writers overlapped. See DEPLOY.md and #54."
    else
        event WARN "no handover after ${HANDOVER_TIMEOUT}s — the lock is still held. Starting anyway WITHOUT the lock: two writers are sharing /pb_data and auxiliary.db may corrupt. See DEPLOY.md, #35 and #54."
    fi

    write_state "$OWNER_FILE" "$INSTANCE_ID" || true
    # Clear our own request, and only ours — never a newer replica's.
    if [ "$(fresh_read "$HANDOVER_FILE")" = "$INSTANCE_ID" ]; then
        clear_state "$HANDOVER_FILE"
    fi
    clear_state "$HANDOVER_ACK"
}

litestream_restore() {
    if [ -n "$LITESTREAM_REPLICA_URL" ] && [ ! -f "$DATA_DIR/data.db" ]; then
        echo "[entrypoint] no database found — attempting Litestream restore..."
        litestream restore -if-replica-exists -config /etc/litestream.yml "$DATA_DIR/data.db" || true
        litestream restore -if-replica-exists -config /etc/litestream.yml "$DATA_DIR/auxiliary.db" || true
    fi
}

litestream_replicate() {
    if [ -n "$LITESTREAM_REPLICA_URL" ]; then
        echo "[entrypoint] starting Litestream replication..."
        litestream replicate -config /etc/litestream.yml &
        LITESTREAM_PID=$!
    fi
}

# Bootstrap superuser on first boot. Uses `create` so an admin-set password is
# preserved across restarts (subsequent boots see "already exists" and no-op).
# Skips on empty/invalid email so a misconfigured secret can't spam SQLite opens
# on every restart.
create_superuser() {
    if [ -z "$PB_ADMIN_EMAIL" ] || [ -z "$PB_ADMIN_PASSWORD" ]; then
        return 0
    fi
    case "$PB_ADMIN_EMAIL" in
        *@*.*) ;;
        *)
            echo "[entrypoint] WARN: PB_ADMIN_EMAIL ('$PB_ADMIN_EMAIL') is not a valid email; skipping superuser bootstrap."
            echo "[entrypoint]       Fix with: azd env set PB_ADMIN_EMAIL <admin@example.com> && azd up"
            return 0
            ;;
    esac
    # shellcheck disable=SC2086 # ENC_ARG is empty or one word
    out=$("$PB_BIN" superuser create "$PB_ADMIN_EMAIL" "$PB_ADMIN_PASSWORD" --dir="$DATA_DIR" $ENC_ARG 2>&1) || true
    case "$out" in
        ""|*"already exists"*|*"UNIQUE constraint"*|*"Value must be unique"*|*"Successfully"*) ;;
        *) echo "[entrypoint] superuser create: $out" ;;
    esac
}

# Fail fast on a wrong-length key: starting with it would either fail to read
# existing encrypted settings or write them under a key nobody can reproduce.
# Reports the length only, never the key.
check_encryption_key() {
    [ -n "$ENC_ARG" ] || return 0
    if [ "${#PB_ENCRYPTION_KEY}" -ne 32 ]; then
        echo "[entrypoint] ERROR: PB_ENCRYPTION_KEY must be exactly 32 characters (got ${#PB_ENCRYPTION_KEY}); refusing to start." >&2
        exit 1
    fi
}

# Field-encryption key pre-flight (#75). Runs BEFORE the handover request is
# written, because once the outgoing replica has released /pb_data a bad key
# can no longer be rolled back: the incoming replica fails closed on startup
# and there is nothing left serving.
#
# `keys check` opens data.db read-only and immutable (no locks, no writes, no
# migrations), so it is safe while the outgoing replica still owns the volume.
# It exits 1 with "keys check: FAILED" only when an encrypted field exists and
# the key-encryption key is definitely missing or wrong, and 0 in every other
# case, including "no encrypted fields" and "could not read the database".
#
# This function FAILS OPEN like the rest of the handover. Only that explicit
# marker blocks the start; a timeout, a crash, a missing binary or an old
# binary without the command (also exit 1, but no marker) logs and continues.
# PB_KEYS_PREFLIGHT=0 disables it.
preflight_field_keys() {
    [ "${PB_KEYS_PREFLIGHT:-1}" = "0" ] && return 0
    [ -f "$DATA_DIR/data.db" ] || return 0
    # a parked (already released) replica restarted by its liveness probe must
    # reach the zombie guard and park, not crash-loop here
    if [ -f "$RELEASED_FILE" ] && grep -qxF "$INSTANCE_ID" "$RELEASED_FILE" 2>/dev/null; then
        return 0
    fi

    tmo=""
    if command -v timeout >/dev/null 2>&1; then
        tmo="timeout 30"
    fi

    # shellcheck disable=SC2086 # tmo and ENC_ARG are empty or whitespace-free words
    rc=0
    out=$($tmo "$PB_BIN" $ENC_ARG keys check --dir="$DATA_DIR" 2>&1) || rc=$?

    case "$rc" in
        0)
            [ -z "$out" ] || echo "[entrypoint] $out"
            ;;
        1)
            case "$out" in
                *"keys check: FAILED"*)
                    # the first line only; it names the field and the key ids, never a key
                    msg=$(printf '%s\n' "$out" | grep -m1 'keys check: FAILED')
                    event WARN "field encryption pre-flight failed, refusing to start BEFORE the handover so the previous replica keeps serving: $msg" >&2
                    exit 1
                    ;;
                *)
                    event WARN "field encryption pre-flight could not run (exit 1, no verdict); continuing. Output: $(printf '%s' "$out" | head -c 300)"
                    ;;
            esac
            ;;
        *)
            event WARN "field encryption pre-flight could not run (exit $rc); continuing."
            ;;
    esac
    return 0
}

# Binary-handover mode: the superuser bootstrap opens data.db and runs
# migrations, so it must not run before the binary owns /pb_data (the shell path
# runs it after acquire_single_writer). Run it once the server answers, which
# means the handover is done and the migrations are applied. Without wget or
# curl it is skipped with a WARN rather than risk a second writer.
create_superuser_when_serving() {
    if [ -z "$PB_ADMIN_EMAIL" ] || [ -z "$PB_ADMIN_PASSWORD" ]; then
        return 0
    fi
    probe=""
    if command -v wget >/dev/null 2>&1; then
        probe="wget -q -T 2 -O /dev/null"
    elif command -v curl >/dev/null 2>&1; then
        probe="curl -sf -m 2 -o /dev/null"
    else
        echo "[entrypoint] WARN: neither wget nor curl found; skipping the superuser bootstrap in binary-handover mode."
        return 0
    fi
    (
        waited=0
        limit=$((HANDOVER_TIMEOUT + 300))
        while [ "$waited" -lt "$limit" ]; do
            # shellcheck disable=SC2086 # probe is a fixed command word list
            if $probe "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then
                create_superuser
                exit 0
            fi
            sleep 2
            waited=$((waited + 2))
        done
    ) &
    WATCHER_PID=$!
}

run_serve() {
    check_encryption_key
    preflight_field_keys
    # The main shell's pid, for the watcher subshell to signal.
    MAIN_PID=$$

    # Before anything opens data.db or auxiliary.db — ahead of the Litestream
    # restore and the superuser bootstrap below.
    if [ "$BINARY_HANDOVER" = "1" ]; then
        # one id for both: the binary reads it as PB_INSTANCE_ID
        PB_INSTANCE_ID=$INSTANCE_ID
        export PB_INSTANCE_ID
    fi
    acquire_single_writer
    start_handover_watcher
    litestream_restore
    litestream_replicate
    # Brief pause so Litestream can read the restored db, match it against the
    # replica, and adopt the existing generation BEFORE PocketBase opens
    # data.db. Without this, the first SQLite write from `superuser create` or
    # `serve` startup can race the initial Litestream sync and look like the
    # start of a new generation in the replica.
    if [ -n "$LITESTREAM_PID" ]; then
        sleep 2
    fi
    if [ "$BINARY_HANDOVER" = "1" ]; then
        create_superuser_when_serving
    else
        create_superuser
    fi
    # shellcheck disable=SC2086
    "$PB_BIN" $DEFAULT_SERVE_ARGS "$@" &
    PB_PID=$!
    # `wait` is interruptible — when SIGTERM arrives the shell jumps to the
    # `shutdown` trap, which kills both children in order and exits.
    set +e
    wait "$PB_PID"
    rc=$?
    set -e
    if [ -n "$WATCHER_PID" ]; then
        kill -TERM "$WATCHER_PID" 2>/dev/null || true
    fi
    if [ -n "$LITESTREAM_PID" ]; then
        kill -TERM "$LITESTREAM_PID" 2>/dev/null || true
        wait "$LITESTREAM_PID" 2>/dev/null || true
    fi
    mark_stopped
    exit "$rc"
}

# Default invocation (no args): supervised serve with Litestream restore + replicate.
if [ $# -eq 0 ]; then
    run_serve
fi

# Global flags pass through directly to claviger.
case "$1" in
    --help|-h|--version|-v)
        exec "$PB_BIN" "$@"
        ;;
esac

# First arg starts with '-' = serve flags (run supervised).
if [ "${1#-}" != "$1" ]; then
    run_serve "$@"
fi

# Otherwise: subcommand passthrough (migrate, superuser, …) — no Litestream
# supervision, no graceful trap, because these are short-lived admin commands.
check_encryption_key
# shellcheck disable=SC2086 # ENC_ARG is empty or one word
exec "$PB_BIN" $ENC_ARG "$@"
