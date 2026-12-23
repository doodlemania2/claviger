# Single-writer handover

SQLite allows one writer, but container platforms (Azure Container Apps, Kubernetes, ECS) start the incoming replica before they stop the outgoing one. Two processes writing one database on shared storage corrupt it (#35). Claviger carries a handover protocol for this. It exists in two forms that speak the same protocol on the same files, so a rollout can mix them:

- the shell form in `entrypoint.sh` (the default today), and
- the in-binary form in `tools/handover` (#72), which runs inside `claviger serve`.

Status: the binary form is **opt-in and default off**. Plain `serve` behaves exactly as before. The shell form stays the default until the binary form has run in production; deleting the shell block from `entrypoint.sh` is the follow-up that closes #72.

## Turning it on

Either of:

```
claviger serve --handover
CLAVIGER_HANDOVER=binary          # same effect, for any `serve`
```

With the container image, set `CLAVIGER_HANDOVER=binary`: `entrypoint.sh` then skips its own handover and passes `--handover`. Two things stay in the shell form on purpose:

- With `LITESTREAM_REPLICA_URL` set, `CLAVIGER_HANDOVER=binary` is ignored (with a WARN) and the shell handover runs. Litestream's restore and replicate steps live in the entrypoint and must come after the handover.
- The superuser bootstrap (`PB_ADMIN_EMAIL`) cannot run before the binary owns the volume, so in binary mode it runs once `/api/health` answers (needs `wget` or `curl`; without both it is skipped with a WARN).

## The protocol

Files in the data directory, identical to the shell form:

| File | Meaning |
|---|---|
| `.pb_singlewriter.lock` | `flock`, held for the life of the serving process |
| `.pb_handover` | incoming to outgoing: "please let go", carrying the requester's id; empty when nobody is asking |
| `.pb_handover_ack` | outgoing to incoming: "I let go", carrying the id it let go for; empty otherwise |
| `.pb_owner` | the id of the replica that owns the volume, or `stopped:<id>` after that replica stopped cleanly |
| `.pb_released` | ids that handed over and must never serve again (last 50) |
| `.pb_handover.log` | durable event log (last 500 lines): `<utc time> <id> <LEVEL> <message>` |

1. **Incoming** (before any database opens: the check runs in an `OnBootstrap` hook ahead of `data.db`): writes its id to `.pb_handover`, then polls every second, never blocking, for the lock **and** proof that the previous owner let go. The lock alone is not proof: a replica that failed open runs without it (#54). Proof is any one of:
   - its own id in the ack;
   - the recorded owner is listed in `.pb_released`: it let go for another replica that died before it served, so nobody is left to ack;
   - `.pb_owner` says `stopped:<id>`: the owner was shut down cleanly (SIGTERM) without being asked to hand over.
2. **Outgoing** (a watcher started when the server starts): sees a request that is not its own and not stale, shuts the HTTP server down, closes the databases (`ClearBootstrap`, which checkpoints the WAL), drops the lock, records itself in `.pb_released`, **then** acks, then parks.
3. **Parking** keeps the process alive without serving, until the platform sends SIGTERM and it exits 0. Exiting would look like a crash and the platform would restart it into a race for the volume. Health probes fail while parked; if liveness restarts the container anyway, it finds its id in `.pb_released` and parks again before opening a database.
4. A request is stale (ignored with a WARN) when it carries this replica's own id, an id in `.pb_released`, or an older azd revision epoch.

It **fails open**. If the wait expires the incoming replica starts anyway with a WARN (`no handover after Ns` when the lock is still held, `never acknowledged` when the lock is free but no ack came). A brief overlap is recoverable; an app that can no longer be deployed is not. Never replace the wait with a blocking startup lock: readiness gates the drain, so a blocked incoming replica deadlocks the rollout (tried and reverted 2026-09-06).

A fresh volume (no lock file) and a replica restarting as the recorded owner do not wait for an ack.

A previous owner that was killed outright leaves no proof. The incoming replica then waits the full timeout and starts with the `never acknowledged` WARN, on purpose. `stopped:` is only written by a replica that was itself confirmed as the single writer, after its databases closed, and a replica that starts without the lock (kill switch, no `flock`, multi-replica) empties a foreign `.pb_owner`, so an old clean stop cannot vouch for a volume that is in use again.

That protection needs the replica in between to touch `.pb_owner`. Two kinds do not: a server started past the entrypoint's handover (`serve` as a passthrough command, or the binary run directly without `--handover`), and a replica from before #64 with `PB_HANDOVER_TIMEOUT=0`. If one of them runs while `.pb_owner` still says `stopped:<id>`, the next replica finds the lock free and the marker in place, and starts at once, next to it. Before #64 it waited out the timeout first and then started next to it as well, with a WARN. Do not run a writer that way on a shared volume.

When several replicas wait at the same time, the last request wins. The waiter without the lock asks again as soon as `.pb_handover` is empty, and the new owner hands over to it. It never overwrites another request, and its wait stays bounded: a waiter from an older azd revision is ignored as stale and fails open.

## Reading the files over NFS (#64)

A Linux NFS client that looked for a file and found none remembers that until its cached attributes of the directory expire: `acdirmin` to `acdirmax`, 30 to 60 seconds by default. Up to #64 the request and the ack were files that appeared and disappeared, so each side polled for a file it had just seen missing:

- the outgoing replica could notice a request up to 60 s late;
- the ack is written a moment after the lock is dropped. An incoming replica that got the lock and looked in between found no ack, and could go on finding none for 30 s or more.

Together that exceeds a 60 s wait. This explains the times in the event log of 2026-10-16 (request noticed after 48 s, ack still unseen 12 s after the release), but it was derived from the code and the documented NFS behaviour and reproduced with a simulated cache, not observed on a real NFS client. The case of 2026-10-12 had another cause: the ack had gone to a replica that died, which the second kind of proof above covers.

Opening a file that **exists** always asks the server (close-to-open consistency). So the state files are now permanent. The rules, for both forms:

- read with an open that has `O_CREAT` (`cat <> file`, `freshRead`): it reaches the server even when the client believes the file is missing;
- write in place and clear by truncating; never delete or rename them.

An empty `.pb_handover` therefore means "no handover in progress"; `claviger keys ...` and `migrate-db` look at its content. Replicas from before #64 hand over to and from this version in both directions. The one thing that is not compatible: `claviger keys ...` and `migrate-db` from **before** #64 only check that `.pb_handover` exists, so after a rollback they refuse to run on the empty file until it is deleted (no server running) or `--offline-ok` is given.

## The timeout and the platform's probes

With both sides on this version a handover takes a poll interval plus the time the server needs to stop. The default wait stays at 60 s. Raising it is not free: the port is closed during the wait, so the startup probe must allow for

    field key check (up to 30 s) + PB_HANDOVER_TIMEOUT + server start and migrations

A container that the startup probe kills during the wait never reaches the fail-open path. It starts over, waits again, and the rollout is stuck, which is the deadlock the design avoids. The templates in `deploy/` allow 180 s (36 checks, 5 s apart). A deployment repo has its own number, and it can be lower. A deployment repo should check:

- the startup probe budget (`initialDelaySeconds + periodSeconds * failureThreshold`) against the sum above, before it raises the timeout;
- that `terminationGracePeriodSeconds` lets the server stop on SIGTERM, or the clean stop is not recorded;
- that the share is not mounted with `nocto`, which turns close-to-open consistency off.

**The first rollout to this version** still has an old outgoing replica, which can take 60 s to notice the request plus its shutdown time. It can end in either WARN once more. For that one deploy a wait of 90 s covers it. With the key check that needs a startup probe budget of 120 s plus the server's start: comfortable at the templates' 180 s, about 20 s to spare at 140 s. Set it back afterwards.

## Configuration

The same variables `entrypoint.sh` reads:

| Variable | Default | Meaning |
|---|---|---|
| `PB_HANDOVER_TIMEOUT` | `60` | seconds the incoming replica waits; `0` disables the whole mechanism |
| `PB_HANDOVER_POLL` | `2` | seconds between the outgoing watcher's looks at `.pb_handover` (a Go duration such as `500ms` also works) |
| `PB_INSTANCE_ID` | hostname | this replica's id (the pod name is stable across a container restart) |
| `CLAVIGER_DB_URL` + `CLAVIGER_MULTI_REPLICA=true` | | several replicas on PostgreSQL overlap by design, so the handover is skipped |

## Events

Every event is appended to `.pb_handover.log`, written to stderr, and logged through `app.Logger()`, so it reaches whatever sink is configured (the SQLite `_logs`, and OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set) with attributes `source=single-writer-handover` and `instance`. Events raised before the logger exists are buffered and flushed once bootstrap finishes. The last event of an outgoing replica (`released to ...`) is written after its databases are closed, so it reaches OTLP and the log file but not `_logs`. Message texts match the shell form, so the existing alerts on `no handover after` and `never acknowledged` keep working.

## Tests

`go test ./tools/handover/ -race` ports every scenario of `scripts/test_entrypoint_handover.sh` (new to new handover, the restarted-after-park replica, slow release, owner restart, kill switch, missing lock support, uncreatable lock file, fail-open timeout, own-id request, multi-replica on PostgreSQL, single replica on PostgreSQL) with two in-process replicas on one temp dir and an overlap ledger, plus two real apps handing a database over through the hooks. `nfs_test.go` and T15 to T23 of the script cover #64: a simulated client that remembers missing files, an owner that released for a dead replica, a clean stop, a killed owner, and a stale clean stop. `shell_test.go` runs the real `entrypoint.sh` against the package, in both directions. The shell script has T13 and T14 for the entrypoint switch.

Not ported: the pre-#54 transition against an old entrypoint file (T3's script form, which needs an old `entrypoint.sh` as input). Its behaviour (no ack, then ignore the retired replica) is covered by `TestNoAckFromOldReplicaFailsOpenThenIgnoresStaleRequest`.
