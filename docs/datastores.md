# Datastores

Claviger stores its data in SQLite by default, exactly like PocketBase. Nothing needs to be configured for that.

## Engines at a glance

One variable chooses the engine, `CLAVIGER_DB_URL`; the URL scheme says which. Unset means SQLite.

| Engine | `CLAVIGER_DB_URL` | Status | Several replicas | `migrate-db` target | Tested versions |
| --- | --- | --- | --- | --- | --- |
| SQLite | (unset) | The default, unchanged. | No (single writer, `entrypoint.sh` handover) | n/a (the source) | bundled `modernc.org/sqlite` |
| [PostgreSQL](#postgresql) | `postgres://` or `postgresql://` | Supported. | Yes, opt-in | Yes | 16, 17 |
| [CockroachDB](#cockroachdb) | `cockroach://` or `cockroachdb://`; a `postgres://` URL that reaches CockroachDB is detected | Supported, with the limits listed in its section. | **Refused** (no `LISTEN`/`NOTIFY`, no advisory locks) | Yes | v25.4 (single node) |
| [MySQL](#mysql-experimental) | `mysql://` | **Experimental.** Passes the tagged suites and the regular ones with documented exceptions; a failed schema change is not rolled back (see the section). | **Refused** | No | 8.4 |
| [SQL Server](#sql-server-experimental) | `sqlserver://` (or `mssql://`) | **Experimental.** Passes the tagged suites, not the regular ones (see the section). | **Refused** | No | 2019 (Azure SQL Edge, 15.0); 2022 untested here |
| MariaDB | `mysql://` or `mariadb://` | **Refused at startup** (no functional indexes in 11.4, which the partial and case insensitive unique indexes need). | n/a | n/a | n/a |
| [libSQL](#libsql-experimental) | `libsql://`, `http://` or `https://` (a sqld or Turso server) | **Experimental** until its CI job has been green on `master`. The tagged suite and the regular suites pass locally; Claviger carries its own pure Go Hrana over HTTP driver (`tools/libsqlhttp`, see the section). | **Refused** (one primary, no coordination) | No (a dump path, see the section) | sqld 0.24.33 |

Everything engine specific lives behind the `Dialect` interface in `tools/dialect`. SQLite's SQL text is pinned byte for byte by `tools/search/dialect_sqlite_golden_test.go`, and the SQLite suites run as before.

## PostgreSQL

Status: **supported, one replica or several** (issue #106, milestones 1 to 7). The storage layer sits behind a dialect interface (`tools/dialect`), the app runs on PostgreSQL 16 and 17, the records API works (filters, sorting, expand, view collections), collections import and export and the migration commands work, every fork feature runs on it, and `claviger migrate-db` copies an existing SQLite install over ([Moving from SQLite to PostgreSQL](#moving-from-sqlite-to-postgresql)). CI runs the Postgres suites on both versions. More than one replica is opt-in ([Several replicas](#several-replicas)). What is not there is zip backups of the database (see [Backups](#backups)). SQLite stays the default and its behavior is unchanged. The lists below say exactly what is and is not there.

### Turning it on

Set one environment variable before starting Claviger:

```sh
CLAVIGER_DB_URL='postgres://user:password@host:5432/dbname?sslmode=require'
```

- Unset (the default): SQLite, with the same behavior, SQL and files as before.
- PostgreSQL 16 or newer is required.
- Claviger creates its tables in the `public` schema of that database (the connection's `search_path`). Use an empty, dedicated database.
- The `auxiliary.db` file (request logs) stays a local SQLite file in `pb_data`, one per replica. It is disposable, and the OTLP log export already ships logs somewhere durable. Only the data database moves.
- The connection string carries the password. It is kept out of error messages, but treat the environment like any other secret store.
- The driver is the pure Go `pgx`, so `CGO_ENABLED=0` builds keep working. It adds about 5 MB to the binary, whether or not you use it.
- Claviger sets pgx's `default_query_exec_mode=describe_exec` unless your URL already sets a mode. pgx's default caches a prepared statement per connection, and Postgres then fails the first read after a collection's fields change ("cached plan must not change result type"). The cost is one extra round trip per query.

### What works

| Area | State |
| --- | --- |
| Startup | Bootstrap, all system migrations (including the audit log, TOTP, API keys, webhooks, sessions and bans, passkeys), settings load and save. |
| Collections | Create, update (add, rename and drop fields, rename the collection, change a select, relation or file field between single and multiple) and delete, with their indexes. |
| Introspection | `HasTable`, `TableColumns`, `TableInfo` and `TableIndexes` work and hide the internal row id column. |
| Migrations | Serialized with a Postgres advisory lock, so two instances starting together cannot both run them. The pre-v0.23 upgrade migrations are skipped (a Postgres database cannot be in that state). |
| Records API | List (paging, `totalItems`, `skipTotal`, `fields`, `expand` including back relations), view, create, update (with the `field+` and `field-` modifiers), delete (with relation cascade), batch (and its rollback). Field types: text, editor, number, bool, email, url, date, autodate, select (single and multiple), relation (single and multiple), file (the stored paths; uploads use the same file storage as on SQLite), JSON, geoPoint, password. |
| Filters and rules | Every operator (`=` `!=` `>` `>=` `<` `<=` `~` `!~` and the `?` any-of variants), `null`, `true` and `false`, parameters, the datetime macros, the `:each` `:length` `:isset` `:changed` `:lower` modifiers, relation paths, back relations (`_via_`), JSON paths, `@request.*`, `@collection.*`, `geoDistance()` and `strftime()`. The list and create/update/delete rules use the same engine. |
| Sorting | Any field, relation path or JSON path, `@rowid` and `@random`. Without a `sort`, records come back in insertion order, like on SQLite. |
| View collections | Create, update, list, filter and expand. Field types are inferred from the real column types of the view. Replacing a view recreates the views that select from it; deleting a table or view drops the views that depend on it. |
| Collections import and export | `GET /api/collections`, the admin UI export and `PUT /api/collections/import` (also `deleteMissing`), with the indexes in PocketBase's portable form on both engines (see [Indexes](#indexes)). A snapshot exported from one engine imports on the other. |
| Migrations | System migrations, user Go and JS migrations, `migratecmd` (`automigrate`, `migrate collections`, `migrate create`) and the JS `$app.db()` / `$dbx` helpers. The generated migrations apply on either engine. Raw SQL in your own migrations must be written for the database you run on ([Your own SQL](#your-own-sql)). |
| Backups | Zip backups hold the files only, with a manifest that says so; verification reports `skipped`; a zip restore is refused. See [Backups](#backups). |
| Superuser SQL (`/api/sql`) | Runs as written. Reads run in a read only transaction, a write that was mistaken for a read is refused by the server and then handled as a write, and the append-only audit log guard resolves quoting and escapes. |
| Request logs | Stay in the local SQLite `auxiliary.db` (list, stats, view, delete). Nothing about logs touches the Postgres database. |
| Audit log | Records, admin actions (collections, settings, keys), retention cleanup, and the append-only rule, including the redaction of secrets. |
| Sessions and bans | Session create/refresh/revoke, conditional `lastSeen` updates (throttled), bans and expiry. |
| API keys | Create, authenticate, `lastUsed` updates, revoke. |
| TOTP | Enrolment, the `lastStep` replay protection, backup codes. |
| Webhooks | Outbox, delivery attempts, retries and failure counters, export. |
| Rate limits | The counters live in the local SQLite `auxiliary.db` (not the data database), so they are unchanged. With one replica that is all there is to it. With [several replicas](#several-replicas) the limits that guard credentials are shared through the database and the rest stay per replica. |
| Field encryption | Encrypted text and JSON fields, `_fieldKeys`, key rotation (with its compare-and-swap row updates and resume), rewrap, convert and strict mode, and `claviger keys check` / `status` / `rotate` / `rewrap` / `convert` / `strict` / `prune`. |
| OIDC provider | All `_oauth*` collections, authorization code flow, refresh token rotation and reuse detection, SSO, key rotation and the JWKS. |
| Organizations and roles | The rule cookbook of [orgs.md](orgs.md) (membership and role rules) runs against Postgres. |
| Passkeys | Registration and login. |

The differences from SQLite that you can observe are listed under [Differences from SQLite](#differences-from-sqlite).

### Limits

| Area | State |
| --- | --- |
| More than one replica | Opt-in and Postgres only: [Several replicas](#several-replicas). Without `CLAVIGER_MULTI_REPLICA=true`, run a single replica. |
| Zip backup and restore of the database | Not planned: use `pg_dump` or point-in-time recovery. |
| Views written in SQLite SQL, raw SQL in your own migrations | Written for the engine you run on, see [Your own SQL](#your-own-sql). `migrate-db` has `--skip-views` for the first. |
| The request logs (`auxiliary.db`) | Stay in a local SQLite file, one per replica. |

A skipped test is not a pass: the `postgres` CI job fails if one of the tests skips, except for the documented known gaps (the `known_gap` tests in `tests/pgtests` and the 16 tests in `tests/postgres_skip.txt`), which are skipped on purpose and printed with their reason.

### Several replicas

Status: **supported on PostgreSQL, opt-in.** SQLite stays a single replica with the `entrypoint.sh` handover, exactly as before. Nothing in this section applies to it.

#### Turning it on

```sh
CLAVIGER_DB_URL='postgres://...'
CLAVIGER_MULTI_REPLICA=true
```

- It is **refused at startup** (with a message that names the variable) unless the data database is PostgreSQL. There is no way to run several replicas on a SQLite file.
- Every replica must run the same version, the same `pb_hooks`/`pb_migrations`, the same encryption environment variable (it is also what the [OIDC provider](oidc.md) derives its cookie and code keys from: without it each replica invents its own dev key, and a login begun on one replica cannot finish on another) and the same key-encryption key (`CLAVIGER_KEK*`, see [field encryption](field-encryption.md)), and share the same file storage. Local disk storage (`pb_data/storage`) does not work with several replicas: configure S3.
- Claviger creates four small tables on first start, under an advisory lock, so replicas that start together do not collide: `_claviger_event_payloads`, `_claviger_cron_runs`, `_claviger_rate_limits`, `_claviger_ceremonies`. A deployment that does not turn the mode on never has them. They are scratch space (rows live minutes to days) and are not part of a backup.
- Each replica uses its normal connection pool plus **one dedicated connection** for `LISTEN` (it cannot be pooled), and borrows a connection for the duration of a cron job. Size `max_connections` for `replicas x (pool + 2)`. A pooler such as PgBouncer must be in session mode for the `CLAVIGER_DB_URL` (or bypassed for the listener); in transaction mode `LISTEN` does not work.
- `auxiliary.db` (request logs) stays a local SQLite file **per replica**, on the container's own disk. The handover of `entrypoint.sh` is skipped when `CLAVIGER_DB_URL` is a Postgres URL and `CLAVIGER_MULTI_REPLICA` is on, because replicas are meant to overlap during a rollout. A single replica on Postgres keeps the handover.

#### What is coordinated, and how

| What was per process | Now | Guarantee |
| --- | --- | --- |
| Realtime subscriptions (`tools/subscriptions`) | Every record change is published on the replica bus (`LISTEN/NOTIFY`, one channel). Each other replica runs it through the regular broadcast code against **its own clients**, so the rules, the filter and the auth of every subscription are evaluated on the receiving replica. Create and update carry only the collection and the record id (the receiver reads the record). A delete carries the field values (not password hashes, not encrypted fields), because the row is gone: the receiver puts the row back inside a transaction that it always rolls back, evaluates the rules there, and sends. Nothing is committed and no hook runs. Payloads over 6,500 bytes are stored in `_claviger_event_payloads` and only their id is notified. | Typically a few milliseconds from commit to the client of another replica. **At most once**: `NOTIFY` is not stored. Events that happen while a replica's listener is disconnected are lost to its clients (the replica reconnects with backoff and resyncs its caches; see below). Per sender order is kept. Clients should refetch after the SSE stream reconnects, as with one replica. |
| OAuth2 popup flow | The redirect from the provider may reach a replica that does not hold the client's realtime connection. It is forwarded over the bus and the replica that has the client delivers it (with the same client IP check). The answer of the redirect page is optimistic: it cannot know whether the other replica accepted. | Works with or without affinity. |
| Auth record changes of connected clients (token key change, deletion, auth collection secret change) | Published as part of the realtime events, so the clients of every replica lose or refresh their auth. | As above. |
| Cron jobs (logs cleanup excepted, see below), including your `cronAdd` jobs | Each tick of each job is taken with a Postgres advisory lock (`pg_try_advisory_lock`, held on a dedicated connection for the run) and recorded in `_claviger_cron_runs` by (job, minute). The replica that gets the lock first and inserts the marker runs the job; the others skip. The marker keeps a replica whose clock is a second late from running the tick again after the first finished. A manual "run now" takes the lock too, so it never overlaps a run on another replica. | **At most once per tick across all replicas.** If the replica dies inside the job, that tick is not retried (the next schedule runs it). The job runs on whichever replica wins, not always the same one. |
| Webhook delivery worker | Every replica polls, and claims due deliveries in one transaction with `SELECT ... FOR UPDATE SKIP LOCKED`, moving `nextAttempt` forward by a one minute lease before it commits. | **Exactly once while replicas live**: no two replicas claim the same delivery. If a replica dies mid attempt, its lease expires and another replica retries it (at least once; the `webhook-id` header is the same, so receivers can deduplicate, as the Standard Webhooks spec says). |
| Settings and collections caches | Upstream reloads them from the `.pb_notify` file watcher, which only sees one machine. The replica that saves publishes an event and the others reload (debounced by 50 ms). | Visible on the other replicas in about 100 ms. Realtime events and API calls that arrive during that window use the previous rules. A replica that was disconnected reloads after it reconnects. |
| Session cache (30 s) | A revoke, an expiry change or an admin edit publishes the session id (or "all"); the others drop the entry. | Effective on the other replicas as soon as the event arrives, and in any case within `core.SessionCacheTTL` (30 s) if an event was lost. Junk session ids are not published. |
| Field encryption keys (data key cache) | Every key operation (rotate, rewrap, convert, strict, prune) takes a database-wide lock, so only one runs in the whole deployment, and publishes a reload when it ends (also after a partial run). Saving a collection reloads them too. | The other replicas can open and write with a rotated key within about 100 ms. A replica that sees a key id it does not know fails that read (`the data key of the encrypted field is not loaded`) until the reload arrives. |
| Webhook endpoints (cache) | Published when an endpoint changes; the others reload and start or stop their worker. | As the settings cache. |
| WebAuthn/passkey ceremonies (begin and finish) | The pending ceremony session is stored in `_claviger_ceremonies` (as well as in memory for the per-replica caps) and consumed there, so begin and finish can land on different replicas and a token is used once. | Sticky sessions are not needed for passkeys. |
| Rate limits that guard credentials | The counters are one atomic `INSERT ... ON CONFLICT` per request in `_claviger_rate_limits`, with the same fixed window as before. Shared: any limiter whose rule name contains `auth`, `otp`, `totp`, `password`, `passkey`, `webauthn`, `verification`, `login`, `token`, `reset` or `email-change`, the always-on WebAuthn login throttle, the OIDC endpoint budgets, the API key failure limit, the TOTP and OTP limits. If the database cannot be asked, the request is counted on the replica instead (a limiter must not take sign-in down with the database). | The limit is the limit of the deployment, not of each replica. A settings reload no longer resets these counters. |
| Migrations | Already serialized by an advisory lock. `initMigrationsTable` (`CREATE TABLE IF NOT EXISTS`, which is not atomic on Postgres) and the insert of the default settings on the first start of an empty database are now race safe too. | Any number of replicas can start at once. |

#### What stays per replica, and why

| What | Why it is acceptable |
| --- | --- |
| Request logs (`auxiliary.db`) and the cron job `__pbLogsCleanup__` / `__pbDBOptimize__` | The files are local. Ship them with OTLP if you need one place. The two jobs clean local files, so they run on every replica. |
| Rate limits that do not guard a credential (the generic API budget: reads, writes, file downloads) | Counting every request in the database would add a round trip to each of them. With N replicas the effective limit is up to N times the configured one. Put a limit at your load balancer if you need a strict global ceiling. |
| Realtime connections and their subscriptions | A connection lives on the replica that accepted it (see affinity below). |
| Password reset, verification and passkey reset "resend" cooldowns | An in-memory 2 minute guard against double clicks. Another replica may send once more. The rate limits above still apply. |
| Apple Sign-In first-login name | Apple sends the user's name once, to the redirect. It is kept in memory of the replica that finishes the OAuth2 call; if the final call lands elsewhere the name is empty. |
| The status of a running field key job in the dashboard | Shown by the replica that started it. The lock that prevents two jobs is global. |
| An account deletion on `/account/delete` that is not confirmed yet, and the same-window provider sign-in | In memory of the replica that started it, for 15 minutes. **They need affinity** (see below): another replica answers 404 or "expired", also to a status call. Nothing was deleted, so starting again is safe. A confirmed deletion is in the database and every replica knows it. |
| Per-replica caps (WebAuthn pending sessions per purpose) | Memory protection, not a security limit. |
| `pb_hooks` state (JS globals), timers, anything your own hooks keep in memory | Same as any scaled-out app: keep state in the database. |
| Zip backups | Not supported on Postgres (see [Backups](#backups)). |

#### Deployment notes

- **Affinity for `/api/realtime`**, and for a provider sign-in on the hosted pages and the deletion page if you use them (`/account/delete`, `/api/oauth2-same-window/`, `/api/oauth2-redirect`, `/api/account-deletion/`). A server that asks for the status of a deletion has no cookie: use the source IP, or treat a 404 as "not confirmed yet" until `expires_in` has passed. The SSE connection and the `POST /api/realtime` that sets its subscriptions must reach the same replica, because the client id exists only there. Everything else (REST, auth, passkeys, the OAuth2 popup flow, OIDC) works behind a plain round-robin load balancer. Use the sticky sessions of your platform (cookie or source IP hash) for `/api/realtime`, for example `stickySessions: affinity: sticky` on Azure Container Apps. A `POST` that lands on another replica answers 404 (missing client id) and the JavaScript SDK reconnects. If a replica restarts, its SSE streams close and the SDK reconnects and resubscribes on another one.
- **Rolling updates.** Replicas overlap; there is no handover. Do not mix versions that disagree on the event payloads: unknown event kinds are ignored, so an old replica misses new notifications until it is replaced, and the caches fall back to their TTLs.
- **Health checks.** `/api/health` answers from the replica you reach and does not wait for the event listener. A replica whose listener is down keeps serving; it logs `Multi replica event channel connection failed` with a retry delay and resyncs when it comes back.
- **Clocks.** Keep replica clocks within a second or so (NTP). The cron slot is the tick time rounded to the minute.
- **Sessions and tokens.** JWTs are verified with the collection secrets from the database, so any replica accepts a token issued by another.
- **Uploads.** S3 (or any shared storage). The `pb_data/storage` folder is local.
- **Security of the bus.** Anyone who can `LISTEN` on the database can read the notifications, which carry record ids and, for deletes, field values (never password hashes or encrypted values). That is no more than a role with `SELECT` can read. Do not grant it to other applications.

#### Tests

The multi replica suite starts two to four apps on one database in one process, each behind its own HTTP server:

```sh
cd scripts/pgembedded
go run . -count=1 -run 'MultiReplica|TestBus|TestRunExclusive|TestRateHit|TestCeremony|TestEnsureSchema' \
  ./tests/pgtests/... ./core ./tools/replica/...
```

It covers cross-replica realtime (create, update, delete, hidden records, rules with auth), OAuth2 forwarding, collection/settings/session invalidation, cron single execution (and the local jobs), webhook claiming (exactly once, with the negative control that the same test fails without the claim), the shared auth rate limit, concurrent start of four replicas, a killed listener (reconnect and resync), large payloads, ordering, and the refusal on SQLite. `scripts/test_entrypoint_handover.sh` has the entrypoint scenarios (T11 overlap without handover, T12 a single Postgres replica still hands over). CI runs it in the `postgres` job.

### Moving from SQLite to PostgreSQL

`claviger migrate-db` copies the `data.db` of a `pb_data` directory into an **empty** PostgreSQL database. It is a one way, offline copy: the source is opened read only and is never modified, so the SQLite install stays a valid fallback until you decide to delete it.

```sh
# 1. stop the server (it is the single writer of pb_data), then rehearse:
claviger migrate-db --dir=/pb_data --to='postgres://user:password@host:5432/claviger?sslmode=require' --dry-run

# 2. copy, verify, report:
claviger migrate-db --dir=/pb_data --to='postgres://user:password@host:5432/claviger?sslmode=require' --verbose

# 3. start Claviger on the new database
export CLAVIGER_DB_URL='postgres://user:password@host:5432/claviger?sslmode=require'
claviger keys check      # only if you use field encryption
claviger serve --dir=/pb_data
```

What it does, in order:

1. Refuses to start when the target database has any table (it never merges or overwrites), unless `--resume` continues an interrupted run of this command, and when a server owns the source directory (the single-writer lock or a handover is in progress, the same check as the `keys` commands) unless `--offline-ok`. It also refuses a source that is older than the binary (it lacks system migrations): start the current version on it once, stop it, then migrate.
2. Builds the schema on the target through the system migrations and imports the collections (structure, rules, indexes in their portable form), exactly like a running app does. The target app uses a temporary data directory; nothing is written next to the source.
3. Copies the rows of every table in `_rowid_` (insertion) order, `--batch` rows per transaction (default 1000). The values are adapted to the Postgres column types: `0`/`1` become booleans, JSON text becomes `JSONB`, numeric text in a number column becomes a number, anything that is not text in a text column becomes text, and an empty string in a JSON column becomes `NULL`. Dates stay text. This covers the system and fork collections too: audit log, sessions, API keys, webhooks, OIDC, organizations, invitations, TOTP, passkeys, field keys. Encrypted field values and the wrapped data keys (`_fieldKeys`) are copied byte for byte; the records they are bound to keep their ids, so they decrypt on the new database.
4. Records the migrations of the source (your own included) so they do not run again, then **verifies**: the row count of every table, a checksum over the ids in insertion order, and a sample of rows (up to 20 per table: the first, the last and evenly spaced ones) compared column by column after decoding (booleans, numbers and JSON by value). Any mismatch fails the command with the table and the row, and keeps the progress marker. On success it prints the report (`--verbose` for the per table lines) and drops its progress marker table.

If the command is interrupted, run it again with `--resume`: every batch is one transaction that also advances a progress marker in the target (`_clavigerMigrateDb`), so it continues after the last committed batch. `--resume` refuses when the source changed since the run started.

After the switch:

- **Set `CLAVIGER_DB_URL`** wherever Claviger starts (the container, the unit file). Keep the `pb_data` directory: the storage files (uploads) and `auxiliary.db` (request logs, rate limit counters) stay there. The logs of the old database are not copied; the OTLP log export already ships them elsewhere.
- **Backups move to `pg_dump` or point-in-time recovery** (see [Backups](#backups)). Zip backups still contain the storage files, not the database. Take a dump of the new database before you delete anything, and keep the dump and the storage files of the same moment together.
- **Field encryption keys travel with the data** (`_fieldKeys`), but the key-encryption key does not: `CLAVIGER_KEK`, `CLAVIGER_KEK_FILE`, `CLAVIGER_KEK_AZURE_KEY_ID` (or the app encryption key) must stay configured exactly as before. `CLAVIGER_DB_URL=... claviger keys check` opens every data key with it, read only, and fails with `keys check: FAILED` when it cannot.
- **Settings encryption** (`PB_ENCRYPTION_KEY`, `--encryptionEnv`) is the same too: the stored settings are copied as they are.
- **View collections** hold SQL. Their queries run as written, so a view written for SQLite usually does not run on Postgres. If the import fails on one, `--skip-views` leaves the view collections out (the report lists them) and you recreate them in PostgreSQL SQL afterwards.
- **Tables that are not collections** (created by hand with raw SQL) are not copied; the report lists them as `not copied`. So are columns of a collection table that the Postgres table does not have (a warning names them).
- **Roll back** by unsetting `CLAVIGER_DB_URL`: the SQLite files were never touched. Anything written on Postgres since the switch stays there.
- The `_rowid_` order, ids, timestamps, password hashes, tokens and signing keys are the same, so sessions, API keys and signed tokens keep working across the switch.

Limits: the copy is a snapshot of the moment the command starts, so stop the server first (`--offline-ok` is your statement that none is running). The rows are copied with plain multi-row `INSERT`s: 300,000 rows of four columns took 2 seconds, verification included, against a Postgres on the same laptop (a remote database is bound by the round trips of each batch, so raise `--batch` there). If the data directory has an unmerged write-ahead log (`data.db-wal` with content, which is only left behind by a crash), the command reads through it and creates the `-shm` file next to the database; after a clean shutdown it opens the file immutable and creates nothing.

### How data is stored

- **Dates stay `TEXT`** in the same fixed format PocketBase always used (`2006-01-02 15:04:05.000Z`, UTC). The filter language and sorting compare them as strings, and it keeps a later SQLite to Postgres copy a plain value copy. They are not `timestamptz`.
- **Numbers are `DOUBLE PRECISION`**, because PocketBase numbers are 64 bit floats end to end. `NUMERIC` would come back from the driver as a string and bring exact decimal arithmetic that SQLite never had.
- **JSON is `JSONB`.** The key order and whitespace of a stored JSON value are not preserved (Postgres normalizes them).
- **Booleans are `BOOLEAN`, ids are `TEXT`** with the same 15 character random default as SQLite.
- **Insertion order** comes from a hidden `_rowid_` identity column on every table Claviger creates (named like the SQLite alias, and reserved: no field can use that name). It is the only schema difference you will see if you query the database yourself, and it is never part of the API.
- **Text columns use the `C` collation** (`TEXT COLLATE "C"`): strings compare, sort and case-fold byte by byte, exactly like SQLite's default `BINARY` collation, whatever the locale of the cluster. Without it `title > "Hello"`, `ORDER BY title` and `~` would depend on `lc_collate` and give other results than SQLite. The cost is that sorting is not locale aware (`Z` sorts before `a`), also on SQLite.
- **Case-insensitive indexes** (`COLLATE NOCASE`, used for example by the auth collections' username index) are created as `lower(column)` expression indexes. No extension (`citext`) is needed, so it works on managed Postgres.
- Reads and writes share one connection pool (SQLite keeps its separate single-writer pool).

### Differences from SQLite

The same data and the same request give the same records on both databases. `tests/pgtests` proves that for about 400 filters, sorts, requests and strftime formats by running them against SQLite and Postgres and comparing the results. These differences remain, and each is a visible skipped case in that suite (the `known_gap` tests, with the reason):

| Case | SQLite | PostgreSQL |
| --- | --- | --- |
| A text, select or relation field compared with a number token (`title = 5`) | false | error (400): Postgres does not coerce between types |
| A number field compared with non numeric text (`views = "abc"`) | false | error (400) |
| A bool field compared with a number (`active = 1`) | works | error (400); use `true` and `false` |
| `meta.n > 5` when `meta.n` holds a JSON string | true (text sorts after numbers) | false (jsonb sorts strings before numbers). The same goes for sorting a JSON path that mixes types. Numbers, booleans and null compare the same on both |
| A multiple select, relation or file field compared as a whole (`labels = '["a","b"]'`, `meta ~ "1,2"`) | matches the compact JSON text | matches jsonb's text, which has a space after `,` and `:`. Use `?=` or `:each` |
| Sorting by a field of a multiple relation or back relation (`sort=tags.name`) | the first related record that the join scans | the smallest (`ASC`) or largest (`DESC`) related value |
| Sorting by a JSON object or array (`sort=meta`) | by the compact JSON text | by jsonb's text (spaces after `,` and `:`) |
| `strftime()` | everything SQLite supports | the formats and modifiers below |
| `strftime('%m-%d', '2024-01-31', '+1 month')` | Mar 2 (overflow rolls forward) | Feb 29 (clamped to the month end) |
| Sorting `NULL` | first (`ASC`), last (`DESC`) | the same (emulated with `NULLS FIRST`/`LAST`) |
| The text of a stored JSON value (a JSON field, the audit log `before`, `after` and `meta`, an exported webhook payload) | as it was written | normalized by `jsonb`: a space after `:` and `,`, keys ordered by length then name, duplicate keys dropped. Parsed JSON is identical, so API clients are not affected |

Things that look like differences and are not: `~` is case-insensitive for ASCII letters on both (`ILIKE` under the `C` collation does not fold other letters, like SQLite), `!=` matches empty and `NULL` the same way, and records come back in insertion order without a `sort`.

**`strftime()` on PostgreSQL** supports the formats `%d %e %f %F %g %G %H %I %j %k %l %m %M %p %P %R %s %S %T %u %U %V %w %W %Y %%`, and the modifiers `start of day|month|year`, `[+-]N second|minute|hour|day|month|year` (and the plural), `weekday N`, `unixepoch`, `julianday`, `auto`, `utc` and `subsec`. The time value is a date string, a column, `'now'` (the default), or a number (a julian day, or unix time with `unixepoch`). Dates are read as UTC whatever the session time zone; an empty or invalid date gives `NULL`, like SQLite. Any other format or modifier (`%J`, `localtime`, `ceiling`, ...) is rejected when the filter is built, with a message that names it.

### View collections

The query of a view collection is **your SQL, run as written**, so on PostgreSQL it must be written in PostgreSQL:

- Quote the identifiers that have capitals (`SELECT id, title AS "postTitle"`); Postgres folds unquoted names to lower case.
- The `id` column must exist, and must be text or castable to text. Use `(ROW_NUMBER() OVER ()) AS id` (note the space) if there is none.
- The Claviger parser that reads the column names of the query wants an expression to be in parentheses (`(views * 2) AS doubled`), like on SQLite.
- No wildcard (`*`) columns, as on SQLite.

Field types come from the real column types of the view: `text` and `varchar` become a text field, `double precision`, `numeric`, `bigint` and `integer` become a number field (integers get "no decimals"), `boolean` a bool field and `jsonb` a JSON field. A column that is a plain field of a collection keeps that field's type and options (select values, relation target, ...), exactly as on SQLite. Other types (dates and timestamps, uuid, arrays) become JSON fields; cast them to `text` in the view to get a text field. SQLite has no column types to read, so unknown expressions there are JSON fields.

### Indexes

The `indexes` of a collection are stored, exported and imported in PocketBase's portable form, the same on both engines, for example ``CREATE UNIQUE INDEX `idx_title` ON `posts` (`title` COLLATE NOCASE) WHERE `title` != ''``. On Postgres the index is built from it (``COLLATE NOCASE`` becomes a `lower(title)` index, the identifiers are quoted with `"`), and `app.TableIndexes()` converts the live definitions back to the portable form, so the indexes in the database can be compared with the ones in the collection. Two limits: an expression index is returned the way Postgres normalizes it (`lower(title || slug)` comes back as `lower((title || slug))`), and an index that uses an access method other than `btree` is returned as Postgres writes it.

### Backups

Zip backups (`pb_data` plus a copy of `data.db`) are a SQLite feature. On Postgres:

- **Creating a backup** (the admin UI, `POST /api/backups`, the cron schedule) still works, and still writes the storage files (when they are local) and the local `auxiliary.db` (logs), but **not the database**. The archive says so in its manifest (`.claviger_backup_manifest.json`: `"dataDatabase": "postgres"` and a note), and the server log records that the database was skipped.
- **Back the database up with `pg_dump`** (or `pg_basebackup`), or with your provider's point-in-time recovery. Do that on the schedule you need; Claviger does not run it for you. Keep the storage files and the dump of the same moment together: the file names are referenced from the records.
- **Verification** (restore verify, #78, also the one after an automatic backup) reports `skipped: database is Postgres` for such an archive, not a failure, and logs it at info level. Archives that do contain `data.db` (taken before a migration to Postgres) still verify as before.
- **Restore** of a zip backup is refused (`POST /api/backups/{key}/restore` answers 400, `RestoreBackup` returns an error) and changes nothing, because it replaces `data.db`. Restore the database with `pg_restore` or point-in-time recovery, and copy the storage files back.
- The admin UI shows a notice on the backups page (`GET /api/health` tells superusers which engine is in use: `data.database`).
- The Litestream and `entrypoint.sh` handover machinery is a SQLite concern and does not apply: leave `LITESTREAM_*` unset.

### Your own SQL

SQL you write yourself runs **as written**: view collections, the superuser `/api/sql` endpoint and `$app.db()` in JS hooks. On Postgres that is Postgres SQL:

- Unquoted identifiers are folded to lower case, so `select createdAt from posts` fails; write `"createdAt"`.
- SQLite-only functions (`json_extract`, `strftime`, `randomblob`, ...) are not available.

Claviger does not translate user SQL; translating it would turn this into a hard fork of the storage layer. That includes the SQL of a view collection: write it for the database you run on (see [View collections](#view-collections)).

**Your own migrations.** Go migrations (`app.DB().NewQuery(...)`, `app.DB().Select(...)`) and JS migrations (`$app.db()`) run on the database of the app, so raw SQL in them must be written for it. Prefer the portable pieces where you can: the `dbx` builders (`app.DB().Select()`, `Insert()`, `Update()`, `AddColumn()`, `CreateIndex()`), `[[column]]` and `{{table}}` placeholders (they take the quote style of the engine), and the collection API (`app.Save(collection)`, which builds the tables, columns and indexes for the engine). In a migration that has to differ, ask the dialect: `core.DialectOf(app).Name()` (`"sqlite"` or `"postgres"`) in Go, or `$os.getenv("CLAVIGER_DB_URL") != ""` in JS (there is no dialect helper in the JS runtime). The helpers that the JS runtime exposes (`$app.db()`, `$dbx.*`, `DynamicModel`) work on both engines. Migrations generated by `automigrate` and `migrate collections` contain collection definitions, not SQL, so they apply on either engine.

**The superuser SQL endpoint (`POST /api/sql`).** It runs the statement as written, so on Postgres it is Postgres SQL (quote camelCase names, no `json_extract`). The columns come back with the Postgres type names, and an error is the server's message. A statement that does not start with a write keyword (`SELECT`, `WITH`, `VALUES`, `SHOW`, `EXPLAIN`, ...) runs in a read only transaction; if the server refuses it because it writes (a `WITH ... DELETE ... RETURNING` is such a statement) it is treated as the write it is. Writes run in one transaction, so several statements either all apply or none. The `_auditLog` table is append only: a write that names it is refused whatever the quoting (`"_auditLog"`, `_auditlog`, `public."_auditLog"`, comments in between, `U&"\005faudit..."` escapes), and so is `DROP SCHEMA`, `DROP OWNED` and `DROP DATABASE`. This is a guard against mistakes and casual tampering, not a security boundary against a superuser who can run arbitrary SQL (anyone who can create a function with dynamic SQL can still reach a table); the append-only guarantee for the records API and the admin UI is unchanged.

### Running the Postgres tests

The same suites run against CockroachDB, MySQL and SQL Server (and libSQL, with its own variables, see [libSQL](#libsql-experimental)); [CI](#ci-for-cockroachdb-mysql-sql-server-and-libsql) runs them report-only on master: point `CLAVIGER_TEST_PG_URL` at a server of that engine (see [CockroachDB](#cockroachdb) and [MySQL](#mysql-experimental) for the URLs and what is skipped). The tests that differ per engine are listed in `tests/pgtests/engine_test.go` (`engineGaps`).

```sh
# against a throwaway local Postgres 16 (downloaded on first use, no Docker needed;
# EPG_VERSION=17 for Postgres 17):
cd scripts/pgembedded && go run .

# or against a server you already have:
CLAVIGER_TEST_PG_URL='postgres://user:pass@localhost:5432/postgres?sslmode=disable' \
  go test -tags postgres -count=1 -v ./tests/pgtests/...
```

Each test creates and drops its own database, so the URL can point at any database on the server (the role needs `CREATEDB`).

The suite runs the same data and requests on a SQLite app and a Postgres app and compares the answers (`filters_test.go`, `records_api_test.go`, `views_test.go`, `strftime_test.go`). To add a filter, add a row to the table in `TestRecordFilters`; give it the number of records it must match so that a filter which matches nothing anywhere cannot pass. A difference that cannot be fixed goes in the table with a `gap:` reason: it runs on SQLite only, shows up in the log as `known_gap/...` with both answers, and fails as soon as the two databases start to agree (so the list can only shrink). Any other skip fails CI. The SQL text of both dialects is also pinned without a database in `tools/search/dialect_sqlite_golden_test.go` (must never change) and `dialect_postgres_test.go`.

**The regular suites on Postgres (M4).** The `core`, `apis`, `oidc`, `cmd`, `forms`, `mails` and `plugins/jsvm`/`migratecmd` suites also run against Postgres, with the fork features (audit log, sessions and bans, API keys, TOTP, webhooks, field encryption and key rotation, OIDC, organizations) exercised by their own tests:

```sh
CLAVIGER_TEST_PG_URL='postgres://user:pass@localhost:5432/postgres?sslmode=disable' \
  scripts/test_postgres_suites.sh
```

`tests.NewTestApp` does it when `CLAVIGER_TEST_DB=postgres` (the script sets it). The SQLite fixture in `tests/data` cannot be used by Postgres, and a hand written Postgres copy would drift from upstream's. So `tests/app_postgres.go` converts it once per test process: the fixture is opened as a normal SQLite app, its collections are imported into an empty Postgres app (which builds the tables, indexes and views through the same import path as production, and exercises it), and the rows of every table are copied with their values adapted to the column types. The result is a template database, and every test app is a `CREATE DATABASE ... TEMPLATE` clone of it (a few ms), dropped in `Cleanup`. Every upstream test therefore keeps its fixture and its assertions. `TestPostgresHarness` fails if the apps are not really on Postgres.

The tests that cannot pass on Postgres are listed in `tests/postgres_skip.txt`, one per line with the reason: they assert SQLite SQL text, SQLite column definitions, query a SQLite catalog or expect `data.db` in a backup. The behavior they cover is tested on Postgres in `tests/pgtests`. The list may only shrink; the CI job prints it, and fails on any other skip, on a failure, on a run that did not use Postgres and on a run that passes fewer tests than the minimum.

**The migrate-db tests (M5).** `cmd/migrate_db_test.go` runs against a server (`CLAVIGER_TEST_PG_URL`, skipped without one): the full `tests/data` fixture and a database with every fork feature populated are migrated and then compared record by record through the records API on both engines (as the same superuser, so token secrets must have travelled); an interrupted run is resumed twice; a non-empty target, a served source and an old source are refused; the verification is shown to catch a deleted row, an extra row and a changed value; and the source directory is checked to be byte for byte unchanged. `scripts/test_migrate_db_smoke.sh` repeats the essentials with the real binary (`serve` on SQLite, `migrate-db`, `serve` on `CLAVIGER_DB_URL`).

**CI.** The `postgres` job is a matrix over the supported majors, pinned to patch releases (16.15 and 17.11): 16 on every PR and push, 17 on pushes to master and manual runs. Each leg runs `tests/pgtests`, the regular suites (`scripts/test_postgres_suites.sh`, which retries a failed test once and reports it as flaky) and the migrate-db smoke test.

**The skip list.** `tests/postgres_skip.txt` went from 35 tests at M4 to 16 at M6. Tests that only asserted a SQLite spelling were made engine neutral with two small helpers (`tests.ColumnType` and `tests.NormalizeQuotes`, one line per test); the 16 that remain assert SQLite SQL text, SQLite catalogs or SQLite column defaults (two are SQLite-only watcher tests that never touch Postgres), and each names where the Postgres behavior is covered. The list may only shrink.

### Transaction bodies can run more than once

PostgreSQL aborts a transaction on a deadlock (40P01) or a serialization
failure (40001), and CockroachDB on a conflicting transaction (40001), and
expects the client to run it again. `RunInTransaction` (and so every batch
request) does that, up to 20 attempts, so **a transaction body can run more
than once** on these engines (and on MySQL after a deadlock). SQLite runs it once.

- Do no outside effect inside a transaction body: no mail, webhook, SMS, call to
  an external service, rate-limit count or log line you rely on seeing once.
  Anything that has to happen once goes into an `*AfterSuccess` hook (or
  `TxInfo().OnComplete`), which runs once, after the commit.
- The `*AfterError` hooks run once too, for the final outcome only; the error of
  an attempt that is run again is not reported to them.
- A single-use credential checked inside the body, such as a captcha token, would
  fail the second attempt. A batch remembers the captcha checks that passed, so a
  retry does not send the token to the provider again.

### For developers

The seam is the `Dialect` interface in `tools/dialect`. Code that has to differ per engine asks `core.DialectOf(app)` (or `dialect.Of(db)` when it holds a builder; a transaction keeps the dialect of its connection). SQLite is the previous behavior moved behind the interface and its SQL text is unchanged. New raw SQL in `core/`, `apis/` or a migration must either work on both engines or go through the dialect. `FORK_SYNC.md` lists the upstream-owned files that call into it.

## CockroachDB

Status: **supported on a single cluster, one or several nodes of it** (issue #106). CockroachDB speaks the PostgreSQL wire protocol and most of its SQL, so it is the PostgreSQL dialect with a CockroachDB variant (`dialect.Cockroach`, name `cockroach`); the PostgreSQL sections above (what works, how data is stored, backups, your own SQL, `migrate-db`) apply unless this section says otherwise. The tagged suites (`tests/pgtests`) pass against CockroachDB v25.4: 439 tests pass and the rest are the skips listed below.

### Turning it on

```sh
CLAVIGER_DB_URL='cockroach://user:password@host:26257/dbname?sslmode=verify-full'
# or, the same thing, because the server is detected after connecting:
CLAVIGER_DB_URL='postgresql://user:password@host:26257/dbname?sslmode=verify-full'
```

- `cockroach://` and `cockroachdb://` are rewritten to `postgresql://` for the driver (`pgx`, the same as for PostgreSQL) and force the CockroachDB dialect. A `postgres://` or `postgresql://` URL gets it too when `SELECT version()` says CockroachDB.
- The data database is the one in the URL, created by you. `auxiliary.db` (logs) stays a local SQLite file, as on PostgreSQL.
- `claviger migrate-db --to='cockroach://...'` works like the PostgreSQL one (the smoke test `scripts/test_migrate_db_smoke.sh` passes against CockroachDB).

### What differs from PostgreSQL

| Area | CockroachDB |
| --- | --- |
| Several replicas (`CLAVIGER_MULTI_REPLICA=true`) | **Refused at startup**, with a message that names the engine. The bus is `LISTEN`/`NOTIFY` (CockroachDB has none) and the cron guard an advisory lock (the functions are missing or no-ops). Run one replica, or use PostgreSQL. |
| Transactions | The default isolation is `SERIALIZABLE`, so a transaction can be aborted with SQLSTATE `40001` when it conflicts with another one. `RunInTransaction` runs the whole function again (up to 20 times, with a growing, jittered delay of at most a second) when that happens. Keep the function free of effects outside the database, as you should anyway; the model hooks that run after commit are only called for the attempt that committed. Single statements outside a transaction are retried by the server. |
| Migrations lock | There is no advisory lock to serialize migrations, so starting two instances at the same moment on an empty database is not guarded: the second one fails on the `_migrations` primary key and can simply be started again. Start one instance first. |
| Changing a field between single and multiple (select, relation, file) | `ALTER COLUMN ... TYPE` that rewrites data is not allowed in a transaction, so this is done only for a collection **without records** (the column is recreated). With records the save is refused with an error that says to add a new field, copy the values and drop the old one. |
| Case insensitive and partial indexes | `COLLATE NOCASE` is a `lower(column)` expression index as on PostgreSQL. CockroachDB cannot create an expression index in a transaction after one was dropped in it, so a collection update renames the old indexes first and drops them after the new ones exist (`FinishIndexDrops`). |
| Text columns | No `COLLATE "C"`: the default collation is already byte order, and the locale `C` is rejected. |
| Row order | The hidden `_rowid_` identity column uses `CACHE 1`, so insertion order holds across nodes (each insert asks the sequence). |
| `ILIKE` and `lower()` | Fold the case of non ASCII letters (`é` matches `É`), SQLite and PostgreSQL's `C` collation only ASCII. The filter operator `~` is therefore Unicode aware on CockroachDB. |
| `strftime()` | The same formats and modifiers as PostgreSQL. CockroachDB has no `pg_input_is_valid()`, so text is cast to a timestamp only if it matches a strict date pattern (months 01-12, days 01-31, hours 00-23); text that does not match is `NULL`, like SQLite. A date that does not exist in its month (`2024-02-30`) matches the pattern and makes the query fail. |
| Backups | As on PostgreSQL, the zip holds files only. The manifest names `cockroach` and points at `BACKUP`. |
| `VACUUM`, `ANALYZE` | Not run (garbage collection and statistics are automatic). |

### Running the tests

```sh
docker run -d --name crdb-test -p 26257:26257 cockroachdb/cockroach:latest-v25.4 \
  start-single-node --insecure --cache=512MiB --max-sql-memory=512MiB

# DDL is slow by default (a 25 second bootstrap). These two settings make it ~2 seconds:
for q in "SET CLUSTER SETTING jobs.registry.interval.adopt = '1s'" \
         "SET CLUSTER SETTING jobs.registry.interval.cancel = '1s'" \
         "SET CLUSTER SETTING sql.stats.automatic_collection.enabled = false"; do
  docker exec crdb-test ./cockroach sql --insecure -e "$q"; done

export CLAVIGER_TEST_PG_URL='postgresql://root@localhost:26257/defaultdb?sslmode=disable'
go test -tags postgres -count=1 -v ./tests/pgtests/...        # about a minute
scripts/test_migrate_db_smoke.sh                               # migrate-db end to end
```

Skipped on CockroachDB (each prints its reason, named `known_gap(cockroach)` or in `engineGaps`): the eight multi replica tests, `TestTryUsesSavepoints` (CockroachDB cannot roll back to a savepoint after DDL; `Try` therefore just runs the function there), the two Unicode `LIKE`/`lower()` cases, and the single to multiple conversion step of `TestCollectionLifecycle` (the refusal above is asserted instead). The container needs about 1 GiB of memory.

The **regular suites** (`CLAVIGER_TEST_DB=postgres`, see `scripts/test_postgres_suites.sh`) build one database per test app from the fixture, because CockroachDB has no `CREATE DATABASE ... TEMPLATE`: about 7 seconds per app instead of milliseconds, so a full `./apis` and `./core` run (several thousand apps) takes many hours and was **not** run. What was run, with `-parallel 1` (several concurrent schema builds conflict on CockroachDB's system tables and fail with `restart transaction` even after the retries): `go test ./core -run '^TestRecord' -skip <tests/postgres_skip.txt>` passes (310 tests, about 8 minutes), and `go test ./apis -run '^TestRecordCrudView$'` passes (23 scenarios, 6 minutes). `TestRecordCrudCreate` was started and stopped unfinished (no failure before it was stopped); the rest of `./apis` was not run. Add `ALTER RANGE default CONFIGURE ZONE USING gc.ttlseconds = 5` to the settings above for such long runs, and drop leftover `pbt_*` databases with `DROP DATABASE ... CASCADE` (CockroachDB has no `WITH (FORCE)`).

## MySQL (experimental)

Status: **experimental** (issue #106). A MySQL 8.0.13+ dialect (`dialect.MySQL`, name `mysql`) passes the tagged suites and, since 2026-12-23, the regular ones against MySQL 8.4, except for the tests listed with their reasons in `tests/mysql_skip.txt` and `tests/postgres_skip.txt` (see [Running the tests](#running-the-tests-1)). What keeps it experimental: a failed migration, collection save or import is **not rolled back** (DDL commits implicitly), `migrate-db` does not target MySQL, several replicas are refused, and SQLite semantics are approximated in places (list below). Do not use it for data you cannot lose. **MariaDB is refused at startup**: its 11.4 has no functional indexes.

### Turning it on

```sh
CLAVIGER_DB_URL='mysql://user:password@host:3306/dbname'     # mariadb:// is accepted and then refused
```

- Create the database yourself, as `utf8mb4` with `utf8mb4_bin`: `CREATE DATABASE claviger CHARACTER SET utf8mb4 COLLATE utf8mb4_bin`. Claviger creates its tables in it. `tls=` and other driver options of the go-sql-driver (`?tls=true`) can be added to the URL.
- The driver is `github.com/go-sql-driver/mysql` (pure Go). The session is opened with `sql_mode=STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION,PIPES_AS_CONCAT,NO_BACKSLASH_ESCAPES` (the filter SQL concatenates with `||` and writes `ESCAPE '\'`), `time_zone='+00:00'`, `collation=utf8mb4_bin`, `multiStatements=true` (the system migrations send scripts) and `optimizer_switch='semijoin=off'`. The last one works around a MySQL 8.4 bug: an `EXISTS` or `IN` subquery over `JSON_TABLE` matched nothing (seen with a `utf8mb4_bin` database), and the back relations and multi value filters need them.
- `auxiliary.db` (logs) stays a local SQLite file.

### How data is stored

| What | MySQL |
| --- | --- |
| Text | `LONGTEXT ... utf8mb4_bin` (byte order, case sensitive, like SQLite's `BINARY`). A literal default is not allowed on a TEXT column, so defaults are expressions: `DEFAULT ('')`. |
| Ids | `VARCHAR(255) utf8mb4_bin`, default `CONCAT('r', LOWER(HEX(RANDOM_BYTES(7))))`. |
| Dates | `LONGTEXT` in the same `2006-01-02 15:04:05.000Z` format, UTC. |
| Numbers, booleans, JSON | `DOUBLE`, `BOOLEAN` (`tinyint(1)`), the native `JSON` type. JSON text is normalized by MySQL (a space after `:` and `,`, keys ordered by length). |
| Insertion order | A hidden `_rowid_ BIGINT AUTO_INCREMENT UNIQUE` column, like PostgreSQL's. |
| Indexes | MySQL cannot index a TEXT column whole, has no partial indexes and no `COLLATE NOCASE`. A plain index on text uses a 191 character prefix key. A **unique** index on text is a unique expression index over `SHA2(column, 256)`, led by a 191 character prefix key of the first column so that `WHERE email = ...` can use it. A partial unique index (`WHERE email != ''`) is an expression that is `NULL` when the condition is false (NULLs never collide), so it keeps its meaning. A partial non unique index is created without its `WHERE`. `COLLATE NOCASE` is `LOWER(column)`. The portable definition is kept in the index comment, and `TableIndexes` returns it, so collections export and import the same indexes on every engine. |
| Unique errors | `Duplicate entry ... for key 'table.index'` (error 1062) is mapped to the `validation_not_unique` error of the field whose name the index name contains (the primary key is `id`). |
| DDL | DDL commits implicitly in MySQL: a migration or a collection **save** that fails half way is not rolled back (the table can keep a new column or lose an index that the stored collection does not know about, and a failed import of several collections keeps the ones that it already created). A single collection **delete** that a check or a hook refuses before the drop loses nothing: those run first and the table is dropped last. Three cases are not covered: an import with `deleteMissing` deletes and saves in one transaction, so a later failure does not bring back the tables that it already dropped; when the `DROP` itself fails, the deletion of the collection's row can still be committed; and hook code that fails after its `e.Next()` cannot undo the drop. |
| Transactions | Deadlocks (1213) and lock wait timeouts (1205) are retried like CockroachDB's `40001`. |
| Affected rows | The rows that an `UPDATE` matched (`clientFoundRows`), not those whose values changed (MySQL's default): the compare-and-swap updates rely on it, so the URL cannot turn it off. |

### Differences from SQLite

Besides the PostgreSQL list above (most of it applies in spirit), these are the cases that the suites show differ on MySQL (each is a `known_gap(mysql)` or an `engineGaps` entry in `tests/pgtests/engine_test.go`):

- `~` and `:lower` fold the case of non ASCII letters (accents stay significant): `title ~ "école"` matches `ÉCOLE`.
- A JSON string that looks like a number equals the number: `meta.n = 5` also matches `{"n": "5"}`, and it sorts among the numbers.
- `strftime()` supports `%Y %m %d %e %H %I %k %l %M %S %f %j %p %w %s %F %T %R %%` and the modifiers `start of day|month|year`, `[+-]N second|minute|hour|day|month|year`, `utc`, `subsec`. **Not supported** (rejected when the filter is built): `%u %U %W %V %G %g %P`, `weekday N`, julian day and unix time numbers, `localtime`.
- The `info` of a table (`app.TableInfo`) reports MySQL's type spellings (`varchar(255)`, `longtext`, `tinyint(1)`) and defaults (`concat(_utf8mb4\'r\', ...)`).
- A view query is MySQL SQL, as written (`CAST(x AS SIGNED)`, not `INTEGER`; a comparison is typed as a number, not a boolean).
- The superuser SQL endpoint (`/api/sql`) runs MySQL SQL as written; the PostgreSQL oriented test of it is skipped.
- The rows of a query without a sort come back in primary key order, not insertion order (the record lists sort by the hidden `_rowid_` and are not affected).
- Several replicas, zip backups of the database (as on PostgreSQL: use `mysqldump`) and `migrate-db` to MySQL are not available. Migrations are not serialized (start one instance first).
- `TestTryUsesSavepoints` is skipped: a failed statement does not abort a MySQL transaction.

### Running the tests

```sh
docker run -d --name mysql-test -e MYSQL_ROOT_PASSWORD=test -e MYSQL_DATABASE=claviger -p 3307:3306 mysql:8.4

CLAVIGER_TEST_PG_URL='mysql://root:test@127.0.0.1:3307/claviger' \
  go test -tags postgres -count=1 -v ./tests/pgtests/...           # about a minute
```

Every test creates and drops its own database (`CREATE DATABASE ... utf8mb4_bin`), so the root user is needed. The regular suites need `CLAVIGER_TEST_DB=postgres` plus the same URL and copy the tables of a template database for every test app (about 0.4 seconds, `tests/app_clone_mysql.go`). `scripts/test_postgres_suites.sh` runs them; give the server memory and redo log (`--innodb-redo-log-capacity=2G`), a full run writes tens of gigabytes. Last local run (MySQL 8.4.6, macOS arm64, 2026-12-23), in parts with that skip list:

| Run | Passed |
| --- | --- |
| `./tests/pgtests` (tag `postgres`) | 421, with 37 documented skips |
| `./core` | about 2,850 |
| `./apis` | about 2,890 |
| `./forms`, `./cmd`, `./mails`, `./oidc` | 77, 75, 44, 157 |
| `./plugins/jsvm`, `./plugins/migratecmd` | 93, 12 |

No failure is left in these runs. (Counts include subtests; the sum of the parts, some of which overlap or were repeated.) Now and then a test that creates many users fails with `username: Value must be unique`: the fixture draws five digit usernames, on every engine; the script repeats a test that failed for that reason once, and names it. Any other failure fails the run.

MariaDB 11.4 is refused at startup, so there is nothing to run against it.

## libSQL (experimental)

Status: **experimental** (issue #106). libSQL is a fork of SQLite that a server (`sqld`, or Turso Cloud) exposes over the network. Claviger speaks to it over HTTP (the Hrana protocol), so **the data database is no longer a file on the app's disk**: the shared file system, and the NFS locking problems that come with it, are out of the picture for `data.db`. The SQL is SQLite's SQL, so the SQLite dialect is reused with a handful of statements turned into no-ops (`tools/dialect/libsql.go`, dialect name `libsql`).

**The driver.** Claviger carries its own client, `tools/libsqlhttp`: a small pure Go (`CGO_ENABLED=0`, standard library only) `database/sql` driver for Hrana over HTTP (`POST /v2/pipeline`). It replaced `github.com/tursodatabase/libsql-client-go`, which Turso marked **deprecated** (the maintained alternatives, `go-libsql` and `turso-go`, are CGO and not clients for a libSQL server), and which pulled an ANTLR runtime and a websocket library into the binary only to split SQL statements and to speak a protocol Claviger does not use. What it does: one connection is one Hrana stream (a baton), so interactive transactions work; several statements without arguments in one call (what the system migrations and the SQL console send) go to the server as one Hrana `batch` that stops at the first failure, and the result is the one of the last statement. The driver splits the script itself (`scan.go`, a port of `sqlite3_complete()`, which knows trigger bodies) because the server's own splitting, the Hrana `sequence` request, **reports success and silently drops the rest when a later statement does not parse**; positional (`?`) and named (`:a`, `@a`, `$a`) arguments; integers, floats, text, blobs, NULL, booleans and `time.Time`; `last_insert_rowid` and the affected row count; an idle stream that the server expired is reopened once, outside a transaction. What it does not do: websockets, embedded replicas, read only transactions, isolation levels, or several statements **with** arguments in one call (refused with an error; nothing in Claviger sends one, the suites below run with that refusal). The store stays **experimental**: the driver is ours to maintain, but it has only been run against sqld 0.24.x and Turso's HTTP API is not covered by the tests.

### Turning it on

```sh
CLAVIGER_DB_URL='libsql://my-db-org.turso.io'                 # TLS (https) to a Turso database
CLAVIGER_DB_AUTH_TOKEN='eyJ...'                               # the JWT of the database, never in the URL
# a self hosted sqld:
CLAVIGER_DB_URL='http://sqld.internal:8080'                   # plain text, https:// for TLS
CLAVIGER_DB_URL='libsql://sqld.internal:8080?tls=0'           # the same, written libsql://
```

- **The scheme chooses libSQL**: `libsql://` (HTTPS unless `?tls=0`, which needs an explicit port), `http://` and `https://`. Nothing else in `CLAVIGER_DB_URL` is HTTP, so there is no clash with the other engines.
- **The auth token** is read from `CLAVIGER_DB_AUTH_TOKEN`. It is also accepted as `?authToken=...` in the URL (the URL value wins when both are set), but prefer the variable: URLs end up in process lists, manifests and logs, the variable does not. A JWT that a sqld started with `--auth-jwt-key-file` (or `SQLD_AUTH_JWT_KEY`) accepts, or a Turso database token. A server without authentication needs no token.
- Other URL parameters: `tls=0` (above) and `proxy=http://host:port` (connect to that address, but send the URL's host as the HTTP `Host` header: a sqld behind an ingress, or one namespace of a multi tenant sqld, which picks the namespace from the first label of the host name). Anything else in the query string is refused.
- **Redaction.** The token and the URL never appear in a Claviger error message (they are replaced by `<redacted>`), and `core.RedactDBURL` masks them for any log line you add. `claviger keys check` reads a libSQL database like any other (it only sends `SELECT`s).
- `auxiliary.db` (request logs) stays a local SQLite file, as with PostgreSQL.
- The driver is pure Go, so `CGO_ENABLED=0` builds keep working. The driver adds no dependency to the module.

### What differs from SQLite

| Area | libSQL |
| --- | --- |
| Pragmas | **None are sent.** The connections are remote and the server owns the file: sqld runs WAL, `foreign_keys=ON` (verified) and a 100 ms `busy_timeout` by default. `journal_mode`, `synchronous`, `cache_size`, `temp_store` and the modernc `_defensive` flag are the server's business. |
| `VACUUM`, `PRAGMA optimize`, `PRAGMA wal_checkpoint` | **Rejected by sqld's statement parser** (`unsupported statement`), so the dialect makes `Vacuum`, `Optimize` and `Checkpoint` no-ops. The periodic checkpoint and optimize jobs log nothing and do nothing for the data database; the server checkpoints its own WAL. `VACUUM` of the data database is not available (the logs database is local and unchanged). |
| Transactions | Interactive transactions work: one `database/sql` connection is one Hrana stream (a baton), `BEGIN` ... `COMMIT`/`ROLLBACK` run on it. The SQLite model is kept: reads use a concurrent pool, **writes go through a separate pool of one connection** (`SeparateWritePool`), because sqld has a single writer too and queuing in the app is cheaper than a round trip that fails with `database is locked`. **A transaction that sits idle for more than about 10 seconds is dropped by the server** (the server answers `STREAM_EXPIRED`; the driver turns it into a failed statement and drops the connection, it never silently starts a new transaction): do not hold a transaction across a slow call (an HTTP request in a hook, for example). Idle pooled connections are fine: the driver opens a new stream when the old one expired (verified live with 12 second gaps). |
| Latency | Every statement is a network round trip (HTTP, no pipelining across statements of one transaction). Co-locate the app and sqld; expect a slower bootstrap (the first start, which runs all system migrations, takes a few seconds against a local sqld). |
| Custom SQL functions | The fork registers **none** on the modernc connection (`core/db_connect.go` only sets pragmas), so nothing is missing: the SQL functions that the app uses are SQLite's own (`json_each`, `json_extract`, `strftime`, `randomblob`, `hex`, `lower`, `PRAGMA_TABLE_INFO`), which sqld has (SQLite 3.47). `regexp()` is also present. **Not available**: `unistr()` (SQLite 3.50+, see the dump note below) and anything that needs a loadable extension. |
| Introspection | `sqlite_master`, `sqlite_schema` and `PRAGMA_TABLE_INFO(...)` work on sqld and are what the SQLite dialect uses. |
| Error messages | `UNIQUE constraint failed: table.column` comes through unchanged, so the unique field errors work as on SQLite. |
| Query log and telemetry | DB child spans and the DB duration metric, as on SQLite (`db.system.name` is `libsql`). |
| SQL endpoint (`/api/sql`) | Runs SQLite SQL. The error texts are sqld's (`SQL string could not be parsed: ...`), a DDL statement reports 0 affected rows, and a script with a syntax error anywhere is refused before any of it runs. |
| Settings encryption, field encryption, every fork feature | Unchanged: they are built on the dialect seam, and the tagged suite runs them (below). |

### Backups

The zip backup does **not** contain the data database (it is in the server): like on PostgreSQL the archive holds the storage files and the local auxiliary database, and its manifest says that the database is `libsql`. A zip **restore is refused**, and so is verification of a backup that lacks the database. Back up the server instead: a snapshot of the sqld data directory (`--db-path`, stop writes or use the volume's snapshot), `turso db shell <db> .dump` / Turso's point in time recovery, or a dump taken through the app's own connection.

### Several replicas

**Refused**: `CLAVIGER_MULTI_REPLICA=true` fails the start with `... is not supported on libsql: several replicas need the LISTEN/NOTIFY and advisory locks of PostgreSQL`. sqld is one primary (replicas are read only), and the realtime bus, the cron guard, the shared rate limits and the cache invalidation of [Several replicas](#several-replicas) are built on PostgreSQL primitives that libSQL does not have. So there is one writer app instance.

What changes for that one instance: the data database no longer needs the single-writer handover, because it is not a file on the shared volume. **`auxiliary.db` is still a SQLite file on the volume**, so `entrypoint.sh` keeps the handover (and the NFS rules of the deployment) for it: the entrypoint is deliberately unchanged. A rollout that overlaps two replicas is safe for the data database (sqld serializes writers) but not for the logs file; leave the handover on.

### Moving from SQLite to libSQL

`claviger migrate-db` targets PostgreSQL and CockroachDB only (it adapts values to Postgres column types and builds the schema through the import path). SQLite to libSQL is a plain copy, because the schema and the values are already SQLite's. Stop the server first (it is the single writer of `pb_data`), then:

```sh
# 1. dump data.db. Use Python's iterdump: the sqlite3 CLI of SQLite 3.50+ writes
#    strings with control characters as unistr('...'), which sqld (SQLite 3.47) cannot read.
python3 - <<'PY' > dump.sql
import sqlite3
for line in sqlite3.connect("pb_data/data.db").iterdump():
    print(line)
PY

# 2a. Turso Cloud
turso db create claviger --from-dump dump.sql

# 2b. a self hosted sqld started with --enable-namespaces: create a namespace from the dump
#     (the file must be readable by the server; an http(s):// URL works too)
curl -X POST http://sqld:8081/v1/namespaces/claviger/create \
  -H 'Content-Type: application/json' -d '{"dump_url":"file:///dumps/dump.sql"}'

# 3. start Claviger on it (a namespace is the first label of the host name)
CLAVIGER_DB_URL='http://claviger.sqld.internal:8080?proxy=http://sqld:8080' claviger serve
```

Checked end to end with `tests/data/data.db` (16 collections): the app started on the imported namespace, all collections and records were there and the migrations were recognised as applied. For a plain (single database) sqld without namespaces, run the dump through its HTTP API or `turso db shell`. The reverse direction is the same dump taken from the server (`sqlite3 new.db < dump.sql`).

### Running the tests

The tagged suite and the regular suites run against a sqld started with namespaces: every test app gets its own namespace, forked from a template that holds the converted fixture (the same conversion as the PostgreSQL mode, a file copy per app).

```sh
docker run -d --name claviger-libsql --ulimit nofile=65536:65536 -p 127.0.0.1:52362:8080 -p 127.0.0.1:55363:8081 \
  ghcr.io/tursodatabase/libsql-server:latest \
  /bin/sqld --enable-namespaces --admin-listen-addr 0.0.0.0:8081
# note: SQLD_ENABLE_NAMESPACES is NOT read from the environment, the flag is required;
# without it every namespace silently resolves to the one default database.

export CLAVIGER_TEST_DB=libsql
export CLAVIGER_TEST_LIBSQL_URL=http://127.0.0.1:52362
export CLAVIGER_TEST_LIBSQL_ADMIN_URL=http://127.0.0.1:55363

go test -tags postgres,libsql -count=1 -v ./tests/pgtests/...           # the tagged suite plus the libSQL-only tests, about 30 seconds
scripts/test_postgres_suites.sh                                         # the regular suites, about 45 minutes
PG_SUITES_PACKAGES=./core PG_SUITES_RUN='^TestRecord' PG_SUITES_MIN_PASS=400 \
  scripts/test_postgres_suites.sh                                       # a part of them
```

The live connection tests (`core.TestLibSQLLive`, `core.TestLibSQLLiveAuth`) use a plain sqld (no namespaces) and one started with a JWT key:

```sh
docker run -d --name claviger-libsql-plain -p 127.0.0.1:18080:8080 ghcr.io/tursodatabase/libsql-server:latest
# an Ed25519 key pair: SQLD_AUTH_JWT_KEY is the URL-safe base64 of the public key,
# the token is a JWT with alg EdDSA signed by the private key
docker run -d --name claviger-libsql-auth -p 127.0.0.1:18082:8080 -e SQLD_AUTH_JWT_KEY=<public key> ghcr.io/tursodatabase/libsql-server:latest

CLAVIGER_TEST_LIBSQL_URL=http://127.0.0.1:18080 \
CLAVIGER_TEST_LIBSQL_AUTH_URL=http://127.0.0.1:18082 CLAVIGER_TEST_LIBSQL_AUTH_TOKEN=<jwt> \
  go test ./core -run 'LibSQL|RedactDBURL' -v
```

The URL parsing, the redaction and the "errors never contain the token" tests need no server. The driver's own tests (`go test ./tools/libsqlhttp`) run against a fake Hrana endpoint; with `-tags libsql` and `CLAVIGER_TEST_LIBSQL_URL` set to the plain sqld they also run a live round trip and a 24 second idle stream check (`-short` skips the latter).

Skipped on libSQL (each prints `known_gap(libsql)`): the eight multi replica tests, and six tagged tests that assert PostgreSQL specific outcomes (`TestIntrospection`, `TestCollectionLifecycle` (PostgreSQL column types and `pg_indexes`), `TestSQLEndpoint` (PostgreSQL SQL and its statement guard), `TestStrftimeMatchesSQLite` (checks the PostgreSQL strftime translation), `TestViewCollections` (PostgreSQL's view column type inference), `TestMultiReplicaOffByDefault` (`information_schema`)). The regular suites skip only what `tests/libsql_skip.txt` lists, each with its reason: tests that open the `data.db` of an archive, assert an error text or a quirk of the local SQLite driver, or count `VACUUM` statements.

Last local run (sqld 0.24.33, macOS arm64, 2026-12-23), in parts with that skip list, 0 failures and no other skip:

| Run | Passed |
| --- | --- |
| `./tests/pgtests` (tags `postgres,libsql`) | 402, with 29 documented skips |
| `./core` | 3,049 |
| `./apis` | 2,902 |
| `./forms`, `./cmd`, `./mails` | 76, 75, 44 |
| `./oidc`, `./sso` | 157, 59 |
| `./plugins/jsvm`, `./plugins/migratecmd` | 93, 12 |

(Counts include subtests.)

**One stall is unexplained.** In one run of `./core` the sqld process stopped answering every request, on all namespaces, right after a series of namespace deletions; it used no CPU and only a restart brought it back. The same tests passed when they were run again. An app does not create or delete namespaces, but the cause is not known, so watch the server with a health check that runs a query: the driver has no request timeout of its own, and a statement without a deadline waits for as long as the server does not answer.

## SQL Server (experimental)

Status: **experimental** (issue #106). A SQL Server 2019+ / Azure SQL dialect (`dialect.MSSQL`, name `mssql`, `tools/dialect/mssql.go`) exists and the tagged suites (`tests/pgtests`) pass against SQL Server 15.0 (Azure SQL Edge, see [Running the tests](#running-the-tests-3): 430 pass, 0 fail, 26 skips), but the regular `core`/`apis` suites were run only on a sample (same section), `migrate-db` does not target SQL Server, several replicas are refused, and SQLite semantics are approximated in places (list below). Do not use it for data you cannot lose. Nothing here needs SQL Server 2022 or newer (no `IS DISTINCT FROM`, `GREATEST`, `JSON_ARRAY`, `ISJSON(.., type)`), so Azure SQL Database and Managed Instance should behave the same; they were not run.

### Turning it on

```sh
CLAVIGER_DB_URL='sqlserver://user:password@host:1433?database=claviger'     # mssql:// is accepted too
```

- **Create the database yourself with a binary collation**: `CREATE DATABASE claviger COLLATE Latin1_General_100_BIN2`. Text columns are compared as bytes, case and accent sensitive, like SQLite's `BINARY` (and every literal, parameter and JSON value follows the database default). Claviger **refuses to start** on a database whose collation does not end in `_BIN2`, and says so. A consequence: identifiers are case sensitive too (`INFORMATION_SCHEMA.TABLES`, not `information_schema.tables`).
- Recommended: `ALTER DATABASE claviger SET READ_COMMITTED_SNAPSHOT ON`, so that readers do not block on writers (the test databases have it).
- The driver is `github.com/microsoft/go-mssqldb` (pure Go). Its URL options work as documented there (`encrypt=`, `TrustServerCertificate=`, `app name=`, ...). Go 1.23+ rejects the self signed certificate of the SQL Server containers (negative serial number): use `encrypt=disable` on a local test server (or `TrustServerCertificate=true` with `GODEBUG=x509negativeserial=1`), or a real certificate. Without any of them the connection fails with `x509: negative serial number`.
- A `[]byte` parameter is sent as text (the driver would send `VARBINARY`, which SQL Server stores in an `NVARCHAR` column as raw UTF-16). Claviger stores no binary data.
- `auxiliary.db` (logs) stays a local SQLite file.

### How data is stored

| What | SQL Server |
| --- | --- |
| Text | `NVARCHAR(MAX) COLLATE Latin1_General_100_BIN2`. Defaults are literals: `DEFAULT ''`. |
| Ids | `NVARCHAR(255)` with the same collation, default `'r' + LOWER(CONVERT(NVARCHAR(14), CRYPT_GEN_RANDOM(7), 2))`. |
| Dates | `NVARCHAR(MAX)` in the same `2006-01-02 15:04:05.000Z` format, UTC (`CONVERT(NVARCHAR(23), SYSUTCDATETIME(), 121) + 'Z'`). |
| Numbers, booleans | `FLOAT`, `BIT`. |
| JSON | `NVARCHAR(MAX)` text, as written (no `json` type before SQL Server 2025). Read with `ISJSON`, `OPENJSON` and `STRING_ESCAPE`. |
| Insertion order | A hidden `_rowid_ BIGINT IDENTITY` column, like PostgreSQL's. |
| JSON paths in filters | `meta.a.b` is read with `OPENJSON(..., '$.a')` and returns a `sql_variant`: a number is a float, `true`/`false` are 1 and 0, a JSON null is NULL, a string is text, an object or array is its JSON text (cut at 4000 characters). The variant compares numbers with numbers and text with text and never fails a conversion, which is what SQLite's dynamic typing gives; `ORDER BY` puts NULL, numbers, then text (`JSONOrderTerm`). |
| Multi value fields (`tags ?= 'x'`, `:each`, back relations) | `OUTER APPLY OPENJSON(...)`: SQL Server cannot `LEFT JOIN` a function over a column of an earlier table. `search.LateralJoin` and `RecordFieldResolver.leftJoin` write it. |
| Indexes | SQL Server cannot index an `NVARCHAR(MAX)`, has no partial or functional indexes, and a unique index treats NULLs as equal. A key that needs it is materialized as a hidden computed column named `_pbx_<index>_<n>` (persisted): a SHA2-256 hash for a unique key on text, `LOWER()` for `COLLATE NOCASE`, a `CASE WHEN <condition>` for a partial index, a 450 character prefix for a plain index on text. Rows that SQLite would skip in a unique index (a NULL key, a partial index whose condition is false) get a key of their own made from their row number, because a filtered index cannot test a computed column. The portable definition is kept in an extended property (`claviger_index`), and `TableIndexes` returns it, so collections export and import the same indexes on every engine. A partial non unique index is created without its `WHERE`. The hidden columns do not show in `TableInfo`/`TableColumns` and are dropped with their index. |
| Unique errors | Errors 2601 and 2627 are mapped to the `validation_not_unique` error of the field whose name the index contains (the primary key is `id`). |
| DDL | Transactional, like PostgreSQL. A column with a default is dropped together with its default constraint (the builder looks it up); tables and columns are renamed with `sp_rename`. |
| Transactions | Deadlock victims (1205) and snapshot update conflicts (3960) are retried like CockroachDB's `40001`. `Try` uses `SAVE TRANSACTION`. Migrations are serialized with `sp_getapplock`. |

### Differences from SQLite

Besides the PostgreSQL list above (most of it applies in spirit), these are the cases that the suites show differ on SQL Server (each is a `known_gap(mssql)` or an `engineGaps` entry in `tests/pgtests/engine_test.go`):

- `~` and `:lower` fold the case of non ASCII letters (accents stay significant): `title ~ "école"` matches `ÉCOLE`.
- A JSON number compares with a number and a JSON string with text, but a JSON string sorts **before** a number (the variant hierarchy), where SQLite orders text after numbers: `meta.n > 5` is false for `{"n": "5"}`. A JSON boolean is 1 or 0, as in SQLite.
- `strftime()` supports `%Y %m %d %e %H %I %k %l %M %S %f %j %p %u %w %s %U %W %V %F %T %R %%`, a julian day or unix time number (`unixepoch`), and the modifiers `start of day|month|year`, `[+-]N second|minute|hour|day|month|year`, `weekday N`, `utc`, `subsec`. **Not supported** (rejected when the filter is built): `%G %g %P`, fractional unit modifiers (`+2.5 days`), `localtime`. A month overflow clamps like PostgreSQL's (`DATEADD`), not forward like SQLite's.
- Sorting by a field of a related record (`sort=author.name`, a multi relation or a back relation) groups the base table by all its columns and sorts by the smallest (`ASC`) or largest (`DESC`) value of the related rows (`MIN`/`MAX`), as PostgreSQL does. `MIN`/`MAX` do not take a `BIT`, so sorting by a related **bool** field fails.
- `JSON_VALUE` and `OPENJSON` raise an error on text that is not JSON: the filter SQL checks `ISJSON` first, **your own SQL** (views, `/api/sql`) must too.
- A query can have at most 2100 bound parameters (the driver's limit): a filter with more values than that fails.
- The `info` of a table (`app.TableInfo`) reports SQL Server's spellings (`nvarchar(max)`, `float`, `bit`).
- A view query is Transact-SQL, as written (`CASE WHEN a > 5 THEN 1 ELSE 0 END`, `+` for concatenation, `ROW_NUMBER() OVER (ORDER BY ...)`, no `||`, no boolean expression as a value); a comparison column is typed as a number.
- The superuser SQL endpoint (`/api/sql`) runs Transact-SQL as written and classifies writes with the generic guess (as on MySQL); the PostgreSQL oriented test of it is skipped.
- Several replicas, zip backups of the database (as on PostgreSQL: use `BACKUP DATABASE` or point-in-time recovery) and `migrate-db` to SQL Server are not available.
- `TestTryUsesSavepoints` passes (SQL Server dooms some failed batches, so `Try` rolls back to a savepoint).

### Refusals

| Request | Result |
| --- | --- |
| `CLAVIGER_MULTI_REPLICA=true` | Refused at startup: several replicas need `LISTEN`/`NOTIFY` and advisory locks (PostgreSQL). |
| A database without a `_BIN2` collation | Refused at startup, with the `CREATE DATABASE` statement to use. |
| SQL Server older than 2019 (`ProductMajorVersion` < 15) | Refused at startup. |
| `claviger migrate-db --to='sqlserver://...'` | Refused: the target must be PostgreSQL or CockroachDB. |
| A zip backup of the database | The archive holds the storage files and the logs database only; its manifest says the data is in SQL Server. |
| The `no_default_driver` build tag | The URL is refused (`SQL Server support is not compiled in`). |

### Running the tests

SQL Server 2022 has no arm64 image. On Apple Silicon under Colima the amd64 image only runs through Rosetta (a separate profile: `colima start claviger-mssql --cpu 4 --memory 6 --disk 30 --vm-type vz --vz-rosetta`; the default 2 GiB VM is too small). On the Mac that this was developed on the Rosetta share was not attached to the VM, so the image ran under QEMU and died at start with "Invalid mapping of address ... in reserved address space". **Azure SQL Edge** (`mcr.microsoft.com/azure-sql-edge`, a SQL Server 15.0 engine, native arm64, retired by Microsoft) is the fallback that the results below were measured on. Its limits: it is the 2019 engine (compatibility level 150), so nothing newer was exercised, and it has no full text search or CLR integration (nothing here needs them).

```sh
docker run -d --name mssql-test -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD='Test_Passw0rd!' -p 1433:1433 \
  mcr.microsoft.com/mssql/server:2022-latest          # or mcr.microsoft.com/azure-sql-edge on arm64

CLAVIGER_TEST_PG_URL='sqlserver://sa:Test_Passw0rd!@127.0.0.1:1433?database=master&encrypt=disable' \
  go test -tags postgres -count=1 -v ./tests/pgtests/...           # about 2.5 minutes
```

Every test creates and drops its own database (`CREATE DATABASE ... COLLATE Latin1_General_100_BIN2`, read committed snapshot on), so the `sa` user is needed; the database in the URL only has to exist (`master` does). The regular suites need `CLAVIGER_TEST_DB=postgres` plus the same URL and build one database per test app from the fixture (about 8 seconds on SQL Server, the fixture's views are adapted: `OVER()` becomes `OVER (ORDER BY (SELECT NULL))`), so a full run takes hours and was **not** run. What was run (skip list: `tests/postgres_skip.txt`, as `scripts/test_postgres_suites.sh` builds it):

| Run | Result |
| --- | --- |
| `./core -run '^TestRecord'` | 310 tests pass. |
| `./core -run '^TestCollection'` | 235 tests pass (`TestCollectionDelete/view_with_reference` too: DDL is transactional here). |
| `./apis -run '^TestRecordCrud'` | 253 tests pass. |

Bugs that these runs found, fixed since: dbx's mssql builder leaves the offset of every unpaged query at 0 and emits `ORDER BY (SELECT NULL) OFFSET 0 ROWS` for it (the query builder is replaced, see `tools/dialect/mssql_builder.go`); the same builder cannot page a `SELECT DISTINCT` without an `ORDER BY`; the fixture's stored view queries (`OVER()`) are SQLite SQL.

## CI for CockroachDB, MySQL, SQL Server and libSQL

`.forgejo/workflows/engines.yml` runs the tagged suite (`tests/pgtests`) against a real server of each engine, on the Forgejo `tdp-linux` runners. It is **report-only**: it triggers on pushes to `master` and on manual runs (Run workflow in the Forgejo Actions tab), never on pull requests; it is not in `ci-ok`'s `needs`; and every job has `continue-on-error: true`, so a failing engine never turns `master` red. An engine is marked supported here only once its job is green.

| Job | Server | How it is started | Selection |
| --- | --- | --- | --- |
| `cockroach` | `cockroachdb/cockroach:v25.4.21`, single node | `docker run` step (a service container cannot pass arguments to the image), then the settings from the CockroachDB section above ("Running the tests") | `CLAVIGER_TEST_PG_URL=postgresql://root@127.0.0.1:26257/defaultdb?sslmode=disable`, tag `postgres`; plus `scripts/test_migrate_db_smoke.sh` |
| `mysql` | `mysql:8.4.6` | service container | `CLAVIGER_TEST_PG_URL=mysql://root:test@127.0.0.1:3306/claviger`, tag `postgres`; plus the regular suites (`scripts/test_postgres_suites.sh`) |
| `mssql` | `mcr.microsoft.com/mssql/server:2022-CU20-ubuntu-22.04` (amd64, 2 GiB or more) | service container | `CLAVIGER_TEST_PG_URL=sqlserver://sa:...@127.0.0.1:1433?database=master&encrypt=disable`, tag `postgres` |
| `libsql` | `ghcr.io/tursodatabase/libsql-server:v0.24.33` (sqld with namespaces) | `docker run` step (arguments after the image name) | `CLAVIGER_TEST_DB=libsql`, `CLAVIGER_TEST_LIBSQL_URL` and `..._ADMIN_URL`, tags `postgres,libsql`; plus the regular suites in full (`scripts/test_postgres_suites.sh`) |

The harness needs no engine specific code: `tests/pgtests` detects the engine from the URL and the server (`engine_test.go`), and the tests that differ per engine are the `known_gap(<engine>)` skips and `engineGaps`. Every job ends with `scripts/ci/check_engine_log`, which fails on a failed test, a panic, a skip that is not a documented known gap, and a run that passes fewer tests than the job's minimum (a green that ran nothing is a failure). To run the same check locally: `go test -tags postgres -count=1 -v ./tests/pgtests/... | tee engine.log; scripts/ci/check_engine_log engine.log 340`.

There is no MariaDB job: MariaDB is refused at startup. The auth token tests of libSQL (a second sqld with a JWT key) and the full regular suites on CockroachDB and SQL Server are not part of these jobs. The images are pinned by hand; Nothing scans workflow service images for updates (Dependabot is gone with the GitHub CI).
