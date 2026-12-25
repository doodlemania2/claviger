# Fork Sync Workflow

How to keep this fork (Claviger) in sync with upstream PocketBase releases.

The model is simple: one trunk (`master`), and upstream comes in by **merge**. No rebase, no force-push, no patch replay.

## Sync Status

**Current:** synced to upstream **v0.43.0** (`928fa9bc`) on 2026-12-03.

> **The `**Current:**` line is machine-read — keep its shape.**
> `.forgejo/workflows/upstream-check.yml` parses the synced version from the first
> line matching `**Current:** synced to upstream **vX.Y.Z** ...`. That is how the
> weekly watcher knows whether to file a sync issue and when to auto-close it. Reword
> the rest freely, but keep that prefix and the bold `**vX.Y.Z**` tag. If the parse
> fails, the workflow errors out loudly. Do not bring back `synced-*` git tags: they
> were never pushed and only caused duplicate issues.

`go-webauthn/webauthn` is at **v0.18.2** (`x` v0.3.1).

## Branches

| Branch | Role |
| --- | --- |
| `master` | The one trunk. All work lands here by PR, including WebAuthn, packaging and every upstream sync. |
| `deploy/azure` | **Release pointer only.** The private ops repo `doodlemania2/stfoa-auth` deploys this branch by default. It is fast-forwarded to a `master` commit that has been tested and approved for prod. Never commit to it directly. |
| `feat/webauthn-passkey-support` | Retired. Left in place, frozen, not deleted. Do not push to it. |

## Upstream facts

- **Fetch URL:** `https://ganigeorgiev.com/git/pocketbase/pocketbase`. No `.git` suffix (`.../pocketbase.git` 404s).
- The browsable page `https://ganigeorgiev.com/pocketbase/pocketbase` is a single-page app that answers HTTP 200 to any path, so a 200 proves nothing. Test with `git ls-remote`.
- **Upstream left GitHub after v0.40.6** (2026-10-26). `github.com/pocketbase/pocketbase` is dead as a sync source; it fetches nothing newer.
- SSH is `ssh://ganigeorgiev.com:8022/...`, but anonymous access is refused.
- Release downloads: `https://ganigeorgiev.com/meta/pocketbase/pocketbase/download/{tag}/{filename}`.
- Upstream's own `CHANGELOG.md` is mangled by their search-and-replace. Trust `go.mod`, not the prose.
- **Module paths.** Upstream's module is `ganigeorgiev.com/pocketbase/pocketbase` (since v0.41.0). **This fork's module is `github.com/doodlemania2/claviger`.** The helper libs keep upstream's paths: `ganigeorgiev.com/pocketbase/{dbx,ozzo-validation/v4,tygoja}` and `ganigeorgiev.com/fexpr`.

## Prerequisites

| Remote | URL | Role |
| --- | --- | --- |
| `origin` | `https://github.com/doodlemania2/claviger.git` | Our fork. Push target. |
| `upstream` | `https://ganigeorgiev.com/git/pocketbase/pocketbase` | Fetch only. Push URL is `DISABLED`. |

```bash
# One-time setup for a fresh clone:
git clone https://github.com/doodlemania2/claviger.git
cd claviger
git remote add upstream https://ganigeorgiev.com/git/pocketbase/pocketbase
git remote set-url --push upstream DISABLED
git fetch upstream --tags
```

A clone whose `upstream` still points at `github.com/pocketbase/pocketbase` fetches nothing newer than v0.40.6. Repoint it with `git remote set-url upstream https://ganigeorgiev.com/git/pocketbase/pocketbase && git remote set-url --push upstream DISABLED`.

Tools: Go 1.27+, Node 24 with `npm`, Docker, golangci-lint v2 (the version pinned in `.forgejo/workflows/test.yml`).

## Sync Procedure

### 1. Fetch and review the delta

```bash
git fetch upstream --tags
git fetch origin
git log --oneline <last-synced-tag>..<new-tag>
git diff --stat <last-synced-tag> <new-tag> -- . ':(exclude)ui/dist'
```

**The owner (Derek) approves each upstream change before it is adopted.** List the substantive changes (not import-path churn) and ask per change. Do not merge before that.

### 2. Merge on a sync branch

```bash
git checkout -b sync/<new-tag> origin/master
git merge --no-ff <new-tag>
# resolve conflicts (see the table below)
scripts/rewrite-module-path.sh      # rewrites ganigeorgiev.com/pocketbase/pocketbase -> github.com/doodlemania2/claviger; idempotent
go mod tidy
gofmt -l .                          # import blocks regroup after the rewrite; gofmt -w the files it lists
go build ./... && go test ./...
```

The rewrite script must run after every merge: upstream's files arrive with upstream's module path. If you resolve a conflict by hand, run the script again afterwards. It is safe to repeat.

Commit the rewrite as its own commit on the sync branch so the merge commit stays a clean upstream merge.

Files the fork modifies that upstream also owns (expect conflicts here):

| File | Risk | Notes |
| --- | --- | --- |
| `go.mod` / `go.sum` | MEDIUM | Take upstream's, then re-add `go-webauthn/webauthn` and the OTLP/grpc pins. Run `go mod tidy`. |
| `core/collection_model.go` | **HIGH** | `MarshalJSON` redaction. See the checklist. Also one line at the top of `onCollectionSaveExecute` and one before the `defer` in `onCollectionDeleteExecute`: `reloadCollectionsCacheOnRollback(e.App)` (logic in the fork-only `core/collection_cache_rollback.go`, #106). It reloads the collections cache from committed state after a rolled-back (possibly retried) transaction attempt, because a retried attempt drops the After*Error hooks that did it. If upstream restructures the two execute funcs, re-add the call. `TestRetriedCollection*` catch a miss. |
| `core/collection_model_auth_options.go` | MEDIUM | Our addition is the `WebAuthn` field (`WebAuthnConfig.Discoverable`, and `WebAuthnConfig.RPID` with its `Validate` calling the fork-only `core.ValidateWebAuthnRPID`, TDP-1076) and one `o.validateSignInMethods(cv)` call in `validate` (logic lives in the fork-only `core/collection_webauthn_validate.go`). #178 adds the `SMSOTP` field (`json:"smsOtp,omitzero"`), its `validation.Field`, one `o.validateSMSOTP(cv)` call and `o.SMSOTP.Enabled` in the MFA method count (logic in the fork-only `core/sms_otp.go`). |
| `core/app.go`, `core/base.go` | LOW/MEDIUM | Our hook methods and fields (incl. `OnAuditEntry`, #74: interface method, `onAuditEntry` field/init/accessor, and `app.registerAuditHooks()` at the end of `registerBaseHooks`). `core/base.go` also has the OTLP `slog` tee and the logger sink-failure tally inside `runLogsWrite`. |
| `core/base.go` (traces/metrics) | LOW | One call, `app.initTelemetry()`, in `Bootstrap` just before `initDataDB` (#76). Must stay before the DB connections. |
| `core/db_connect.go` | LOW | Four lines at the top of `DefaultDBConnect`: `openTelemetryDB` returns the instrumented driver only while telemetry is active (#76). |
| `apis/base.go` | LOW | Two lines in `NewRouter`: `telemetryMiddleware()` bound first, and `bindMetricsApi` after `bindSQLApi` (#76). |
| `core/events.go`, `core/record_tokens.go`, `pocketbase.go` | LOW | Mostly import-order conflicts. `core/record_tokens.go` also carries `TokenClaimPasskeyAt` and `NewPasskeyAuthToken` (passkey step-up, #73). |
| `tests/app.go`, `tests/api.go` | LOW | Race fix (#49): `EventCallsSnapshot()` in `tests/app.go`, and `tests/api.go` reads events through it instead of `EventCalls`. Kept in the fork, not sent upstream. If upstream rewrites those reads, keep the snapshot call. `tests/api.go` also has a fork field `ApiScenario.WaitFor` (polled after `Delay`, before expectations; used by the OTP request test to wait for the FireAndForget send). Upstream test files changed for flakiness (Postgres, slow DB): `apis/record_auth_otp_request_test.go` (the "existing auth record (with < 9 non-expired)" scenario waits via `WaitFor` for the sentTo update instead of a fixed 100ms delay) and `apis/realtime_test.go` `TestRealtimeRecordResolve` (fresh clients per scenario; waits for the expected event count plus a 100ms quiet period instead of a 250ms window). Keep both if upstream's versions conflict. |
| `apis/record_auth_otp_request_test.go` | LOW | The "existing auth record (with < 9 non-expired)" scenario polls up to 2s for `sentTo`: the mail send and the `sentTo` update run in a `FireAndForget` routine, which can finish after the mail count on Postgres (#106). Keep the poll if upstream rewrites that check. |
| `apis/record_auth.go` | LOW | Our route bindings, including the discoverable login and step-up routes and `RequireFreshPasskey` on credential delete (#73), and `request-sms-otp` / `auth-with-sms-otp` (#178, handlers in the fork-only `apis/record_auth_sms_otp.go`)., and `request-password-reset-by-identity` (handler in the fork-only `apis/record_auth_password_reset_identity.go`, same rate limit and captcha action as `request-password-reset`). |
| `pocketbase.go` | LOW | Two lines (#71): `oidc.Register(pb.App)` in `New` (before the help command is hidden) and `pb.RootCmd.AddCommand(oidc.NewCommand(pb))` in `Start`, plus the `oidc` import. Nothing else of the OIDC provider touches upstream-owned code. |
| `go.mod` / `go.sum` (OIDC) | MEDIUM | `github.com/zitadel/oidc/v3 v3.51.17` and `github.com/go-jose/go-jose/v4 v4.1.6` are direct deps (#71); the rest (`doublestar`, `chi`, `securecookie`, `gu`, `httpforwarded`, `rs/cors`, `zitadel/schema`) are indirect. `otel`, `otel/metric` and `otel/trace` moved to v1.46.0 because of them. Keep the pins on a sync, then `go mod tidy`. `github.com/skip2/go-qrcode` (MIT, no dependencies, #83) is a direct dep used only by `tools/qr`; re-add it if a take-upstream resolution drops it. |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` | LOW | System collection count is +6 again (#71): `_oauthClients`, `_oauthRequests`, `_oauthTokens`, `_oauthRefreshTokens`, `_oauthConsents`, `_signingKeys` (24 to 30). The paging scenario in `collection_test.go` now expects `_oauthRefreshTokens`/`_oauthTokens` on page 2. |
| `Makefile` | LOW | `oidc-conformance` target (#114): runs `scripts/oidc-conformance-instance.sh`. |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` (again) | LOW | One more system collection (#114): `_oauthSso`, the single sign-on sessions of the hosted sign-in page (31 to 32, and the paging scenario). |
| `core/apikey.go`, `core/audit_model.go`, `pocketbase.go`, `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go`, `apis/orgs_routes_test.go` | `_orgClosure` (#84): added to `APIKeyForbiddenCollections` and `auditExcludedCollections`; `NewOrgsCommand` registered in `pocketbase.go`; system collection count 39 to 40; the one-level hierarchy route test now expects deeper trees. |
| `ui/src/router.js`, `ui/src/store.js`, `ui/src/main.js`, `ui/src/css/_main.css` | LOW | `#/oidc` route and nav entry, the client modal import and the `oidc.css` import (#71). Rebuild `ui/dist` (not committed on the #71 branch). |
| `THIRD_PARTY_NOTICES.md` | LOW | Added the OIDC provider's dependencies (#71). |
| `ui/index.html`, `ui/src/store.js`, `ui/public/images/favicon.png`, `ui/public/images/favicon_prod.png` | LOW | Claviger favicon. `index.html` links `favicon.svg`, `favicon.ico` and `apple-touch-icon.png` (new files in `ui/public/`); `store.js` points the default favicon at `./favicon.svg` instead of the dev/prod PNG pair; the two PNGs are replaced by the 32 px Claviger mark. Take upstream's, re-apply, rebuild `ui/dist`. The server-rendered pages get the same icons from `apis/favicon.go`. |
| `pocketbase.go`, `cmd/serve.go` | LOW | Built-in handover (#72): `handover.Register(pb.App)` in `NewWithConfig` after `oidc.Register`, and in `serve` the `--handover` flag plus a warning when it (or `CLAVIGER_HANDOVER=binary`) is set on an app built without `pocketbase.New` (`handover.Attached`). Both import `tools/handover`. Nothing binds unless the flag or the variable is set. Tests: `go test ./tools/handover/...`. |
| `apis/base.go`, `core/base.go` | LOW | Children's check-in (#82): `bindCheckinApi(app, apiGroup)` in `apis/base.go` and `app.registerCheckinHooks()` in `registerBaseHooks`. Re-add both lines if upstream rewrites those lists. |
| `ui/src/css/_main.css` | LOW | `@import "forkPages.css"` after `oidc.css` (padding of the fork's admin pages' toolbars, #153). |
| `core/record_model.go` | LOW | Audit log (#74): `cascadeRecordDelete`/`deleteRefRecords` take a leading `ctx` and use `app.WithContext(ctx).Delete`/`.SaveNoValidate`, so cascade deletes keep the audit actor. Re-apply if upstream touches those two functions. |
| `apis/record_crud.go` | LOW | Audit log (#74): both `NewRecordUpsert` calls take `e.App.WithContext(auditContext...(e))` (upstream removed `form.SetContext` in v0.43.0), and `recordDelete` uses `e.App.WithContext(auditContext(...)).Delete`. Without them every API change is attributed to `system`. |
| `apis/sql.go` | LOW | Audit log (#74): write queries mentioning `_auditLog` are rejected in `executeQuery`. |
| `tests/api.go` | LOW | Audit log (#74): `OnAuditEntry` is dropped from the "no other events" check unless the scenario lists it. |
| `apis/base.go` | LOW | One line in `NewRouter`: `bindFavicon(app)` before `bindHostedAssets(app)` (file `apis/favicon.go`, fork-owned): the favicon files under `/api/assets/`. The site root is left to `pb_public` so operators can override it. Re-add the line if upstream rewrites the list. Run `go test -run Favicon ./apis/`. |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` | LOW | System collection count is one higher again (`_auditLog`); the paging scenario in `collection_test.go` expects `_authOrigins` on page 2. |
| `core/collection_model_test.go`, `plugins/migratecmd/migratecmd_test.go` | LOW | JSON snapshots: keep the `webauthn` field (incl. `discoverable`) and any new upstream `*ResetToken`/`*Template` fixture keys. |
| `apis/record_auth_methods.go` | LOW | `webauthn` response gained `discoverable` and `passkeyOnly` (#73); `smsOtp` (omitted unless on, #178) with `senderName` (falls back to the app name, trimmed), `termsUrl` and `privacyUrl` for the hosted consent line (#752). |
| `core/collection_query_test.go` | LOW | System collection count is upstream's plus one. |
| `plugins/jsvm/binds_test.go` | LOW | Hook count. See the checklist. `TestBindMails` expects the hosted confirm links (`/auth/confirm-...`, not `/_/#/auth/confirm-...`; see `mails/hosted_links.go`). |
| `.gitignore` | LOW | Keep both sides. |
| `ui/dist/*`, `ui/package-lock.json` | LOW | Take upstream's, then rebuild `ui/dist` (see the checklist). |
| `README.md`, `.github/` | LOW | Upstream may delete or change these. Keep the fork's copy. |

### 3. Pitfall checklist (re-verify after every merge)

- [ ] **Token redaction.** `core/collection_model.go` `MarshalJSON` must blank `Secret` on every `*ResetToken` config, including `PasskeyResetToken` (upstream has none). If upstream adds a new token type, add the matching `alias.X.Secret = ""` line. Check with `grep -n 'ResetToken.Secret' core/collection_model.go`, and keep the `notExpected` list in `TestCollectionSerialize` in step. A missing line leaks the secret through the API.
- [ ] **Passkey reset token type.** `core/record_query.go` `FindAuthRecordByToken` must keep the fork's `case TokenTypePasskeyReset` (secret `PasskeyResetToken.Secret`); upstream has no such type and a merge can drop the case. Check with `grep -n TokenTypePasskeyReset core/record_query.go`, and run `go test -run 'PasskeyReset' ./core/... ./apis/...`. Without it every emailed reset link is rejected (#39).
- [ ] **modernc SQLite.** `apis/TestSQLRun/single_write_query` expects `affectedRows: 1` for DDL. modernc reports 1, upstream's mattn reports 0. Keep the fork's value.
- [ ] **Builder wrappers (since v0.43.0).** A transaction app and every `App.WithContext` copy hand out core's `contextDBBuilder`, not a bare `*dbx.DB`/`*dbx.Tx`. Fork code must never type-switch on a builder directly: use `dialect.Of`, `dialect.IsTx` or `b.Unwrap()`. On SQLite a missed wrapper is invisible (the fallback dialect is SQLite); on Postgres the system migrations get SQLite SQL (`randomblob`). Check with `grep -rnE '\.\(\*dbx\.(Tx|DB)\)' --include='*.go' . | grep -v _test` and run the Postgres jobs, not only the SQLite suite.
- [ ] **`modernc_versions_check.go`** pins the expected sqlite/libc versions. Keep it in step with `go.mod` when they change.
- [ ] **Audit log guards.** `core/audit_model.go` must stay intact after a merge: the `__pbAuditGuard__` model hooks (create only with the unexported writer context, never update/delete), the `_auditLog` collection update/delete guards, and the `OnRecord{Create,Update,Delete}Execute` capture hooks at priority 100 (they must stay *inside* upstream's priority-99 execute handlers). The `_auditLog` definition guard has one deliberate hole, `core.WithAuditSchemaChange(ctx)` (`auditSchemaCtxKey`), for fork migrations that evolve the audit schema; it must not unlock deletes or entry writes (`TestAuditSchemaChangeBypass`). Run `go test -run 'Audit' ./core/... ./apis/...`. If upstream adds another write path for records that bypasses `Save`/`Delete`, it bypasses the audit too.
- [ ] **API keys.** `loadAuthToken` in `apis/middlewares.go` must keep the `core.IsAPIKeyToken` branch ahead of `FindAuthRecordByToken`, and `enforceAPIKeyScopes` (`apis/apikey_auth.go`) denies unknown routes unless the key has `*`: if upstream adds an auth flow or account-changing route, add it to the deny list there. Run `go test -run 'APIKey' ./apis/...`.
- [ ] **Sessions and bans (#93).** Four small hunks in upstream-owned code call into `apis/sessions_auth.go`: `loadAuthToken` (`checkSessionClaim`), `recordAuthResponse` in `apis/record_helpers.go` (`checkNotBanned` before the MFA step, `attachSession` after it), `recordAuthRefresh` (`carrySession`, `skipSessionAttach`) and the password reset request (`silentlyRefuseBanned`). Keep `attachSession` *after* `checkMFA`: a session must exist only once the sign-in is complete. `core/base.go` calls `registerSessionHooks`. Run `go test -run 'Session|Ban|Legacy|Impersonate' ./apis/...`. Tokens without a `sid` are deliberately not checked (they are the pre-deploy tokens); do not "fix" that.
- [ ] **OIDC provider (#71).** `pocketbase.go` must keep `oidc.Register(pb.App)` and the `oidc` command. The provider refuses to run outside dev mode without the settings encryption key (it would have to store signing keys in clear text); `go test -run 'TestDisabledWithoutEncryption' ./oidc` pins it. `hiddenFields` in `oidc/hooks.go` re-hides `secretHash`, `privateKey`, `tokenHash` and the request secrets in `OnRecordEnrich` (the records API unhides every hidden field for superusers): if upstream changes enrich ordering, run `go test -run 'TestNoSecretsInAPIResponsesOrAudit' ./oidc`. Zitadel quirks we work around and that an upgrade may fix or break: it advertises the implicit grant unconditionally (`serveDiscovery` strips it; the device endpoint is now kept, #96), it loses `acr` on refresh (re-added in `SetUserinfoFromRequest`), `SigningKey(ctx)` is not told the client (`withClientAlg`), and `ValidateAuthReqScopes` lets the standard scopes through (`CreateAuthRequest` re-filters). After bumping `zitadel/oidc`, run the whole `./oidc` suite.
- [ ] **API key lifetime.** Changing the owner's password does not revoke their API keys, by design (like personal access tokens); revoking is always explicit (`DELETE /api/apikeys/{id}`).
- [ ] **`plugins/jsvm/binds_test.go`** asserts exact hook counts. If the merge adds or removes a hook on `core.App`, update the count (`TestHooksBindsCount`).
- [ ] **`ui/dist` rebuild.** Use Node 24. `rm -rf ui/dist && cd ui && npm ci && ./node_modules/.bin/vite build`. Always `npm ci`, never `npm install` (npm 10 strips the `libc` fields from the lockfile and breaks the Linux CI install). Run vite directly, not `npm run build`. Then `git diff --quiet ui/package-lock.json`. Commit the regenerated `ui/dist`. Never build it against a symlinked or older `node_modules` (a worktree's linked one included): the output then differs from the release job's `npm ci` build and GoReleaser refuses the dirty tree (v1.0.0, #173). The `ui/dist is current` job in `test.yml` checks this on every PR.
- [ ] **Module path ldflag.** `Dockerfile` and `.goreleaser.yaml` use `-X github.com/doodlemania2/claviger.Version=`. A stale `-X` package is silently ignored by the linker, so the binary would report the default version. Verify with a built binary: `claviger --version`.
- [ ] **`.goreleaser.yaml` before hook.** Upstream's hook runs `go test ./...`; ours keeps only `go mod tidy` (#175). Keep it out when taking upstream's file: the release job already requires a green `test.yml` run, and the hook times out on the fork's `apis` suite.
- [ ] **No stale imports.** `grep -rn 'github.com/pocketbase/\|ganigeorgiev.com/pocketbase/pocketbase' --include='*.go' .` must show nothing for the main module path (helper libs under `ganigeorgiev.com/pocketbase/{dbx,ozzo-validation,tygoja}` are expected).
- [ ] **Go version.** If upstream bumped the `go` directive in `go.mod`, bump the builder image in `Dockerfile` (`FROM golang:X.Y-alpine`), the `Requires Go X.Y+` line in `CLAUDE.md`, and the Go version in `.github/workflows/release.yaml`. Only the CI Docker build catches a stale builder image.
- [ ] **Lint.** `make lint` with golangci-lint v2 at the version pinned in `test.yml` (at least v2.12.0, since `golangci.yml` names `gomodguard_v2`). It must be built with at least the Go that `go.mod` resolves to, or it fails with `export data version ... greater than maximum supported`.
- [ ] **WebAuthn.** Run `go list -m -u github.com/go-webauthn/webauthn github.com/go-webauthn/x`. If newer, read the release notes for breaking changes (`webauthn.Config` fields, `Credential` shape, removed constants), bump, `go mod tidy`, then run the ceremony suite: `go test -count=1 -run 'TestWebAuthnCeremony|TestInitWebAuthn' ./apis/`. It is the only suite that exercises a successful registration and login with real signatures.
- [ ] **Docker smoke.** `docker build -t claviger:sync-test .`, run it, and `curl -sf localhost:8090/api/health`. CI repeats this plus the handover scenarios.
- [ ] **Known flaky tests** (re-run the single test before investigating; ignore unless other tests fail):

  | Test | Cause |
  | --- | --- |
  | `core/TestNotifyWatcher_CollectionsUpdate` | `fsnotify` duplicate WRITE events on macOS. Skipped on darwin since #199 (still runs on Linux). |
  | `core/TestNotifyWatcher_SettingsUpdate` | Same macOS `fsnotify` flake. |
  | `apis/TestDefaultRateLimitMiddleware` | Timing-sensitive windows; flakes under CI load on Linux. |
  | `tools/cron/TestCronStartStop` | Timing-sensitive scheduler assertions under CI load. |
  | `core/TestImportCollections` | Load-sensitive test-app setup (the `tests.NewTestApp()` error is discarded). |

### 4. Pull request and merge

Open a PR from `sync/<new-tag>` to `master`. Wait for CI (`Test` workflow: tests, lint, Docker build, handover scenarios) to go green. Merge with a **merge commit**, not rebase and not squash. The upstream merge must stay a merge so the next sync has a common ancestor.

Then update **Sync Status** above (the `**Current:**` line and the History section) on `master`, in the PR or right after it.

### 5. Release pointer

After the merged `master` commit has been tested and approved for prod:

```bash
git fetch origin
git push origin <tested-master-sha>:deploy/azure     # fast-forward only; no --force
```

Git refuses a non-fast-forward push. If it refuses, stop and find out why; do not force it.

Pushing `deploy/azure` does not deploy. Production deploys are a separate manual step in the private repo `doodlemania2/stfoa-auth` (start a dry run, then the deploy, then watch `/api/health`).

## Fork-modified upstream files

Upstream-owned files the fork edits. Re-check these on every sync merge (conflicts, and tests that assert exact output).

| File | Fork change (issue) |
| --- | --- |
| `core/backup.go` | Auto backup starts a background restore verification after the heartbeat (#78). |
| `core/backup_create.go` | Writes `.claviger_backup_manifest.json` (per-table row counts) into every archive; `zipWriter.copyBytesToZip` (#78). |
| `core/backup_restore.go` | Drops the manifest from the extracted dir so it never lands in `pb_data` (#78). |
| `core/settings_model.go` | `BackupsConfig.DisableVerify` (#78). Exact-JSON assertions in `core/settings_model_test.go` carry the field. |
| `core/backup_test.go` | `verifyBackupContent` expects the manifest entry (#78). |
| `apis/backup.go` | `POST /api/backups/{key}/verify`; list adds `verification`/`verifying`; delete clears the stored result (#78). |
| `ui/src/settings/backups/backupsList.js`, `backupsForm.js` | Verification badge and button; auto-verify switch (#78). |
| `core/base.go` | One call, `app.registerWebhookHooks()`, right after `app.registerAuditHooks()` in `registerBaseHooks` (#77). |
| `core/audit_model.go` | `_webhookDeliveries` added to `auditExcludedCollections` (#77). |
| `apis/base.go` | `bindWebhooksApi(app, apiGroup)` after `bindMetricsApi` (#77). |
| `tools/telemetry/telemetry.go` | `webhookDeliveries` counter field and instrument (`claviger.webhook.deliveries`) (#77). |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` | System collection count is two higher (`_webhooks`, `_webhookDeliveries`: 18 to 20); the paging scenario's page 2 now starts at `_auditLog` (#77). |
| `ui/src/main.js`, `ui/src/router.js`, `ui/src/store.js`, `ui/src/css/_main.css` | Webhooks page import, route, header link, stylesheet (#77). |
| `plugins/jsvm/internal/types/generated/types.d.ts` | `BackupsConfig.disableVerify` (regenerates with `make jstypes`) (#78). |
| `core/collection_model_auth_options.go` | `OAuth2ProviderConfig.InitProvider` calls `provider.SetExtra(c.Extra)` unconditionally (upstream guards it with `c.Extra != nil`), so the Microsoft provider requests `openid` by default on a multi-tenant URL (TDP-1047 U4 review). |
| `tools/auth/microsoft.go` | `FetchAuthUser`, `default:` branch of the email-source switch: on a multi-tenant auth URL (`/common/`, `/organizations/`, `/consumers/`, or unset) the email is `extractIdTokenVerifiedXmsEdovEmail` instead of the Graph `mail`; a pinned tenant id keeps `mail`. New helpers `multiTenant()` (auth URL or token URL) and `multiTenantURL()`, `SetExtra` adds `openid` when the id_token supplies the email, and a `strings` import (TDP-1047 U4). `TestRecordAuthWithOAuth2MicrosoftEmailSource` pins it. |
| `apis/middlewares.go` | `loadAuthToken` hands tokens starting with `clv_` to `loadAPIKeyAuth`; the JWT path below is untouched (#95). |
| `core/settings_model.go` | `settings.secretFields()` is now the single list of masked secrets, used by `Settings.MarshalJSON` and the settings audit diff (#110). |
| `apis/middlewares.go` | `securityHeaders` sends `Strict-Transport-Security: max-age=15552000` on HTTPS requests (replaces upstream's `@todo` line; `CLAVIGER_HSTS=off` disables). Test: `TestSecurityHeadersHSTS` (TDP-1047). |
| `forms/record_upsert.go` | Without manage access the form resets an `smsOtp.verifiedField` to its stored value and clears it when the number changes, so a client cannot set `phoneVerified` (M7). Test: `TestSMSVerifiedFieldIsNotClientWritable`. `Submit` also calls `form.needsStaleGuard()` / `saveUnlessStale()` (`forms/record_upsert_sms.go`): a non-manager update of an account of an `smsOtp` collection re-reads the stored `tokenKey` in a transaction after a no-op write that locks the row (every engine) and answers 409 when it differs from the one the form loaded, so a stale update cannot undo a text-message takeover (TDP-1047 U6). The phone number of such an account is also read-only for non-managers (`checkSMSPhoneLocked`, called from `validateFormFields`). Tests: `TestSMSOTPStaleOwnerUpdateCannotUndoTheTakeover`, `TestSMSOTPPhoneIsLockedForTheOwner`. |
| `apis/record_crud.go` | `recordDelete`: a non-superuser deleting a `_webauthnCredentials` row through the generic route needs a fresh passkey, batch included (L4). Test: `TestGenericRecordsDeleteOfPasskeyNeedsFreshPasskey`. |
| `apis/record_helpers.go` | `expandFetch` writes the sealed-note read audit and bumps the grant's `readCount` for `?expand=` reads of pastoral notes (M9; takes the caller IP); `checkMFA` hunk as above. Tests: `TestPastoralSealedNoteReadViaExpand*`. |
| `apis/realtime.go` | The broadcast loop skips a sealed pastoral note for every non-author (L1). Test: `TestPastoralRealtimeSealedNoteNeverReachesANonAuthor`. |
| `apis/record_auth_with_password.go` | Lockout reserves an attempt (`Allow`) before the password check and refunds it on success, no lock held (M8). Tests: `TestAccountLockout*`. |
| `apis/record_auth_with_webauthn.go` | `register-begin` needs proof (`requirePasskeyEnrolmentProof`: password, TOTP code or a fresh passkey/sign-in); `confirm-passkey-reset` begin needs the TOTP code of an enrolled account; the `passkeyreset` session purpose (M2, M3). Tests: `security_m2_*`, `security_m3_*`, `security_review*`. |
| `core/collection_import.go` | `ImportCollections` delegates to the new `ImportCollectionsWithContext` (ctx reaches the saves/deletes, so imports are attributed) (#110). |
| `apis/settings.go`, `apis/collection.go`, `apis/collection_import.go` | `e.App.WithContext(auditContext(e)).Save/Delete(...)` and `core.ImportCollectionsWithContext` so settings and schema changes carry the superuser and IP (#110). |
| `core/audit_model.go` | One call, `app.registerAdminAuditHooks()` (new file `core/audit_admin.go`) in `registerAuditHooks` (#110). |
| `apis/record_auth_verification_confirm.go`, `record_auth_email_change_confirm.go`, `record_auth_password_reset_confirm.go`, `record_auth_with_otp.go`, `record_auth_with_oauth2.go`, `record_auth_passkey_reset_confirm.go`, `record_auth_totp.go`, `record_auth_with_webauthn.go` | `WithContext(auditContext(As)(e, ...)).Save/Delete(...)` instead of plain `Save/Delete` so auth-flow writes carry the actor and IP; unauthenticated flows use `auditContextAs` (self actor). `verifySecondFactor`/`consumeBackupCode` take a leading `ctx`. In `record_auth_with_oauth2.go` the unverified-link cleanup deletes external auths one by one (`WithContext(ctx).Delete`) instead of `DeleteAllExternalAuthsByRecord` (#110). |
| `apis/record_crud.go` | The create path uses `auditContextForCreate(e, collection)` (anonymous sign-up of an auth record is attributed to the new record, `meta.self`) (#110). |
| `apis/record_crud.go` | `recordUpdate` calls `grantKeyPhoneChange(e, form, collection, data)` (`apis/apikey_provision.go`) right after the manage-rule check: a request made with a `phone:<collection>` API key may change the locked phone number. One line; drop it and `TestAPIKeyPhoneChange` fails. |
| `apis/record_auth_with_oauth2_test.go` | The scenario `store name with Apple provider` no longer replaces `auth.Providers["apple"]`, which leaked into every parallel test: the mock is in the fork-only `apis/oauth2_apple_mock_test.go` and answers only `mockAppleClientId`. If upstream's block comes back, the `TestHostedErasure*` tests fail with `wrong_account`. |
| `core/external_auth_model.go` | The verified-upgrade cleanup deletes external auths with the event context (`txApp.WithContext(e.App.Context()).Delete(...)`) instead of `DeleteAllExternalAuthsByRecord`, so the unlinks keep the actor (#110). |
| `apis/record_auth_with_oauth2.go` | `sendOAuth2RecordCreateRequest` wraps both of its errors in `markOAuth2NoAccount` (fork-only `apis/record_auth_with_oauth2_noaccount.go`): the status and message stay upstream's, and the data gains `oauth2: {code: "oauth2_no_account"}`, which the hosted sign-in page tests to offer connecting the identity. Re-apply if upstream rewrites that function. `TestOAuth2NoAccountIsMarkedAndATokenLinks`. |
| `apis/record_auth_with_oauth2.go` | `oauth2Submit`, existing-record branch: the password reset, secret and link clean-up run only when the sign-in makes the account verified (`becomesVerified`: it proves the address, or the account has none) and the caller is not signed in to it, and `releaseClaimedOAuth2Email` runs before it. Upstream resets the password of every unverified account at **every** signed-out sign-in; taking its block back brings the repeated wipe back. `TestA2OAuth2SignInDoesNotResetTheOwnerRepeatedly`, `TestA2FirstProofMatrix`. The upstream case `existing linked OAuth2 (unverified user)` of `TestRecordAuthWithOAuth2` expects the reset; ours expects no change. |
| `apis/record_auth_with_oauth2.go`, `apis/record_auth_with_oauth2_test.go` | `oauth2Submit`, new-record branch: one call, `limitOAuth2SignUp(payload, e.OAuth2User.Email)`, right after the email is filled in (fork-only `apis/record_auth_with_oauth2_signup.go`). The scenario `creating user (valid create data with non-empty valid submitted email)` expects a random password. `TestOAuth2SignUpFields` covers it. |
| `core/record_tokens.go` | `NewPasskeyResetToken` delegates to `newPasskeyResetToken(extra)`; `NewStaffPasskeyResetToken` adds the `staffIssued` claim. `TestA2StaffRecoveryIsNoTakeover`. |
| `apis/record_auth_with_oauth2.go` | One call, `checkOAuth2Fresh(e, form, provider, token)`, right after `FetchToken` and before anything is read or written (fork-only `apis/oauth2_fresh_demand.go`): it notes when the person signed in at the provider and refuses a provider session that is not a new sign-in when the app demanded one. Without it every forced provider sign-in ends in 401 at `/oidc/login/finish` (fail closed). `TestProviderSignInMustBeFresh` (oidc) catches it. |
| `apis/record_helpers.go` | `checkMFA`: `rememberFirstFactor(e, mfa)` before the pending `_mfas` row is saved and `recallFirstFactor(e, mfa, currentAuthMethod)` before it is deleted (fork-only `apis/sign_in_facts.go`), so that a session with two factors keeps both methods and what a provider said as first factor. `TestProviderAsTheFirstOfTwoFactors` (oidc). |
| `ui/src/collections/providerSettingsModal.js`, `ui/src/collections/oauth2/oidcOptions.js` | One line shows the `requireAuthTime` switch (fork-only `ui/src/collections/oauth2/freshSignInOption.js`); the OIDC options keep it when the user info comes from the URL. |
| `apis/record_auth_with_oauth2_redirect.go` (#186) | `oauth2RedirectHandler`, right after the empty-state check: a state with the prefix `clvsw_` goes to `oauth2SameWindowRedirect` (fork-only `apis/oauth2_same_window.go`, routes bound from `apis/base.go`), the hosted pages' same-window sign-in. Every other state takes upstream's realtime path unchanged. Re-apply if upstream rewrites the handler's opening. `TestOAuth2SameWindowFlow`. |
| `apis/record_auth_with_oauth2_redirect.go` | The sign-in window no longer goes to the admin UI (`../_/#/auth/oauth2-redirect-*`, which an edge gateway guarding `/_` would intercept): `oauth2FailureRedirect`/`oauth2SuccessRedirect` redirect to the public `oauth2-done?r=...` page (`apis/oauth2_done.go`, routes bound in `apis/record_auth.go`) instead of rendering upstream's `apis/internal/systemui` success/failure pages (v0.43.0), which load the admin UI's CSS from `/_/` and close the window with an inline script. Upstream's IP-change confirmation page (`oauth2ConfirmationRedirect`, `POST /api/oauth2-redirect/confirm`) is used as is. `apis/record_auth_with_oauth2_redirect_test.go` takes upstream's scenarios and rewrites the success/failure expectations into Location checks (`forkOAuth2DoneRedirect`). Re-apply if upstream touches those functions. `TestOAuth2DonePage`. |
| `core/audit_model.go` | `AuditActor.Self` and one `resolveSelfAuditActor(entry, e.Record)` call in `auditNextAndWrite` (new file `core/audit_actor.go`) (#110). |
| `core/backup.go` | `registerAutobackupHooks` calls `registerBackupEncryptionHooks()` and the cron name goes through `BackupStoredName` (".enc" when encrypting) (#78). |
| `core/backup_create.go` | `CreateBackup` maps the name with `BackupStoredName`, loads the key source up front (a missing key fails before any file is written) and passes it to `createZip`/`newZipWriter`, which stream the zip through `backupenc.NewWriter` (the plaintext archive never touches the disk) (#78). |
| `core/backup_restore.go` | Both restore paths decrypt an encrypted backup into the temp dir with `copyBackupAsZip` / `decryptLocalBackupToTemp` before anything in `pb_data` moves (#78). |
| `core/settings_model.go`, `core/settings_model_test.go` | `BackupsConfig.Encrypt`. The exact-JSON assertions carry `"encrypt":false` (#78). |
| `apis/backup_create.go` | `backupNameRegex` accepts `.zip.enc`; the unique-name check uses the stored name; key errors (`core.ErrBackupEncryptionKey`) are shown in the 400 message (#78). |
| `apis/backup.go` | The list adds `encrypted` (name ends with `.enc`) (#78). |
| `apis/backup_upload.go` | `uploadedBackupType` accepts a `*.enc` file that starts with the backup magic, besides application/zip (#78). |
| `pocketbase.go` | `Start()` registers `cmd.NewBackupsCommand(pb)`; `skipBootstrap` returns true for the `backups` subcommands (offline file operation) (#78). |
| `ui/src/settings/backups/backupsForm.js`, `backupsList.js`, `backupCreateModal.js`, `backupUploadButton.js` | Encrypt switch with the key warning, lock icon and download note, `.zip.enc` name pattern, `.enc` accepted by the upload picker (#78). |
| `plugins/jsvm/internal/types/generated/types.d.ts` | `BackupsConfig.encrypt` (hand-added) (#78). |
| `apis/audit_test.go` | The anonymous create scenario expects the self actor instead of `system`; `seedAuditEntry` clears the entries written by the fixture's migrations (#110). |
| `core/settings_model.go`, `core/settings_model_test.go` | `Settings.Audit` (`AuditConfig.RetentionDays`, `0` = forever), validated in `PostValidate`. The exact-JSON snapshots in `TestSettings_DBExport` (both subtests) and `TestSettingsMarshalJSON` end with `,"audit":{"retentionDays":0}` (#110). |
| `core/audit_model.go` | `auditRetentionDays(app)`: `CLAVIGER_AUDIT_RETENTION_DAYS` wins when it is a valid non-negative number, otherwise `Settings.Audit.RetentionDays` (#110). |
| `ui/src/settings/application/pageApplicationSettings.js` | Imports and renders `auditAccordion` (new file), keeps `audit` in the form settings (#110). |
| `plugins/jsvm/internal/types/generated/types.d.ts` | `Settings.audit` and `AuditConfig` (hand-added, a full `make jstypes` regeneration churns every random type id) (#110). |
| `apis/base.go` | `bindAPIKeysApi(app, apiGroup)` (#95). |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` | System collection count 18 -> 19 for `_apiKeys` (#95). The conductor reconciles the count across agents. |
| `ui/src/router.js`, `ui/src/store.js` | `#/settings/api-keys` route and nav entry (#95). |
| `core/base.go` | `app.registerSessionHooks()` (#93). |
| `apis/middlewares.go` | `loadAuthToken`: `checkSessionClaim` after `FindAuthRecordByToken` (#93). |
| `apis/middlewares.go` | `logRequest`: the logged `url` and `referer` pass through `redactURLForLog` (`apis/log_redact.go`), which blanks token-bearing query and fragment values such as `id_token_hint`, `code`, `state` (#187). The OTLP log export copies the same record, and spans carry no URL. `go test -run 'TestRedactURLForLog|TestRequestLogRedacts' ./apis/`. |
| `apis/record_helpers.go` | `recordAuthResponse`: `checkNotBanned` before the MFA step, `attachSession` after it (#93). |
| `apis/record_auth_refresh.go` | `carrySession` keeps the sid and extends the session; `skipSessionAttach` for non-refreshable tokens (#93). |
| `apis/record_auth_password_reset_request.go` | `silentlyRefuseBanned` (#93). |
| `apis/record_auth_impersonate.go` | Required `reason`, superusers cannot be impersonated, `impersonatedBy` claim, session method `impersonate`, audit entry (#93). |
| `apis/record_auth_impersonate_test.go` | Success scenarios send a `reason` (#93). |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` | System collection count 19 -> 21 for `_sessions` and `_bans` (#93); the paging/sorting scenario now expects `_apiKeys` on page 2. The conductor reconciles the count across agents. |
| `ui/src/main.js`, `ui/src/records/recordUpsertModal.js`, `ui/src/records/recordImpersonateModal.js` | "Sessions and ban" menu entry and modal import; impersonation asks for a reason (#93). |
| `core/settings_model.go` | `Settings.Captcha` field, validated in `PostValidate`, `Captcha.SecretKey` masked in `MarshalJSON` (#91). Exact-JSON assertions in `core/settings_model_test.go` carry the `captcha` object. |
| `apis/record_auth.go` | `requireCaptcha(...)` bound after the rate limit on auth-with-password, request-otp, login-begin, request-(password\|passkey)-reset and request-verification (#91). |
| `core/settings_model.go`, `core/settings_model_test.go`, `apis/record_auth_with_password.go` | `Settings.AccountLockout` (`core/settings_account_lockout.go`), validated in `PostValidate`; the exact-JSON snapshots end with `,"accountLockout":{"maxFailures":0,"windowSeconds":0}`. `recordAuthWithPassword` calls `accountLockoutFor` / `check` before the lookup, `failed` on a bad password and `succeeded` on a good one (`apis/account_lockout.go`, #139). Run `go test -run AccountLockout ./apis/`. |
| `apis/apikey_auth.go` | `enforceKeyRecordsRoute` hands writes to auth collections to `enforceKeyProvisioning` (`apis/apikey_provision.go`, scopes `provision:<collection>` and `manage:<collection>`, `core/apikey.go`, #141; `bindKeyEmailChange` hooks `OnRecordUpdateRequest`; scope `phone:<collection>` with `bindKeyPhoneChange`; the three scopes are superuser-owned only: `core.ValidateAPIKeyRestrictedScopes` at creation in `validateKeyScopes`, `effectiveAPIKeyScopes` strips them at use in `core.AuthenticateAPIKey`). If upstream adds a records route or changes how auth records are written, re-check it. Run `go test -run APIKey ./apis/`. |
| `core/record_model.go`, `core/external_auth_model.go` | Upstream paths that rotate the token key (`onRecordSaveExecute` on a password or email change, and verifying an account that has OAuth2 links). `core/apikey_owner.go` (`registerAPIKeyOwnerHooks`, bound on `OnRecordUpdateExecute`/`OnRecordDeleteExecute` at priority 98, outside the `_authOrigins` cleanup at 99 and the audit entry at 100, so a replayed transaction fails the save instead of skipping the write) revokes the keys of an account whose stored token key differs after the save, in the same transaction, and deletes them with the account. If a merge adds another place that rotates the key it is covered; one that stops rotating it silently stops revoking. Run `go test -run 'APIKey' ./core ./apis`. |
| `apis/record_crud.go` | `recordCreate`: `checkCaptcha(e, CaptchaActionSignUp)` for guests creating auth records (#91). |
| `apis/record_auth_methods.go` | `authMethodsResponse.Captcha` (omitted when no action requires a captcha) (#91). |
| `apis/middlewares_rate_limit.go` | `newPersistentRateLimiter`, `rateLimiter.name/persist`, `rateClient.attach` and the `record` call in `consume`; `destroyRateLimitersStore` calls `forgetRateLimitStoreEntries` (#91). |
| `apis/serve.go`, `apis/extensions.go` | The admin UI CSP comes from `adminUICSP(e.App)` (equals `defaultCSP` unless the login requires a captcha) (#91). |
| `apis/record_auth_with_password.go`, `apis/record_auth_with_otp.go`, `apis/record_auth_with_oauth2.go`, `apis/record_auth_otp_request.go` | One line each for the key measures: `beginSignIn` after the input is validated (`beginOAuth2SignIn` after the provider user is fetched), `countCodeSent(...)` around `mails.SendRecordOTP`. A lost line silently stops the count. `go test -run Measures ./apis/`. |
| `tools/telemetry/telemetry.go` | `captchaVerifications` counter (`claviger.captcha.verifications`) (#91). |
| `ui/src/router.js`, `ui/src/store.js`, `ui/src/auth/pageSuperuserLogin.js` | `#/settings/captcha` route and nav entry; captcha token on the superuser password and OTP request (#91). |
| `plugins/jsvm/internal/types/generated/types.d.ts` | Needs `make jstypes` for `Settings.captcha` (not regenerated on the #91 branch to avoid alias-name churn). |
| `ui/index.html` (brand, TDP-887) | Title is `Claviger admin`, adds `og:site_name`, links `/libs/leaflet/leaflet.css`, and the `<noscript>` text says Claviger. Re-apply the four edits after a merge. |
| `ui/src/base/leaflet.js`, `ui/public/libs/leaflet/` (TDP-887) | The `import "leaflet/dist/leaflet.css"` line is removed; the stylesheet (and its images and licence) is served from `ui/public/libs/leaflet/` and linked in `index.html`, so the build emits no colour literals the brand checker would flag. After a merge, drop the import again and re-copy the files if the leaflet pin moved. |
| `ui/src/css/vars.css` (brand, TDP-887) | Rewritten: the fleet brand tokens (`--paper`, `--ink`, `--brand`, ... from `presence/brand.json`) in `:root` plus a `prefers-color-scheme: dark` block; every upstream variable (`--primaryColor`, `--surfaceColor`, ...) is mapped onto them; fixed `--on-accent` (#FAF7F0) feeds `--accentTxtColor`, because the operator accent defaults to a mid-dark blue. Colours follow the OS only: the old `[data-color-scheme]` block is a media query. Keep ours on conflict, then add any new upstream variable name to the mapping. `node scripts/check-brand.mjs --app ui/dist --brand presence/brand.json` must report 0 findings. |
| `ui/src/css/{base,animations,erd,fonts,form,layout,modal,toast,oidc,orgs,webhooks}.css` (brand, TDP-887) | Colour literals replaced by brand tokens or `color-mix(...)` of tokens (`transparent` borders become `color-mix(in srgb, currentColor 0%, transparent)`); `fonts.css` declares Newsreader, Public Sans and JetBrains Mono from `/fonts/brand/` and the IBM Plex faces are gone; `base.css` skeleton loader uses `@keyframes skeletonPulse` (in `animations.css`) instead of the gradient shine; `erd.css` has a flat background instead of the dot grid; dark-only rules in `form.css` and `toast.css` are `@media (prefers-color-scheme: dark)` blocks. After a merge, re-run the brand checker and replace any new literal the same way. |
| `ui/src/store.js`, `ui/src/base/appHeader.js` (brand, TDP-887) | The manual light/dark picker is removed (`colorSchemeButton`, `userColorScheme`, its localStorage key and tab-sync message); `activeColorScheme` follows `prefers-color-scheme` only. If upstream touches the header or the store scheme code, keep the picker out. |
| `ui/public/fonts/ibm-plex-*` (deleted), `ui/public/fonts/brand/` (new, TDP-887) | Upstream's IBM Plex files are deleted; the brand woff2 files and their SIL OFL licences live in `ui/public/fonts/brand/`. A merge that re-adds `ibm-plex-*` is a modify/delete conflict: delete them again. |
| `apis/base.go` (brand, TDP-887) | One line in `NewRouter`: `bindBrandAssets(app)` (serves `/api/assets/brand.css` and `/api/assets/fonts/*`, fork-only `apis/brand_assets.go`). Re-add it if a merge drops it; `TestBrandAssetsAreServedAndLinked` catches a miss. |
| `core/base.go` | One call, `app.registerFieldEncryptionHooks()`, after `app.registerWebhookHooks()` (#75). |
| `core/record_field_resolver_runner.go` | One hunk in `finalizeActivePropsProcessing`, right after the hidden-field check: `checkEncryptedFieldFilterable(field)` rejects encrypted fields (`encryptedText`, `encryptedJSON`) in every filter, sort and API rule (#75). The only way to cover rules and relation traversal; client filters alone could be pre-validated in the handler, rules could not. |
| `core/record_field_resolver_runner.go` | Restricted register entries (`core/register_filter.go`): the three final results of `processActiveProps` go through `r.maskRestricted`, and every relation and back-relation join condition (main query and multi-match) ends with `r.restrictedJoin(...)`. A new join or return added upstream needs the same. `TestA2RestrictedRegisterEntryIsNoFilterOracle`. |
| `core/base.go` | One call, `app.registerOrgHooks()` (file `core/org.go`), after `app.registerFieldEncryptionHooks()` (#79a). |
| `core/audit_model.go` | One call, `auditOrgMeta(entry, e.Record)` in `auditNextAndWrite` (`core/org.go`): `meta.orgId` / `meta.orgIds` (#79a). |
| `core/apikey.go` | `_orgs`, `_orgMembers`, `_orgRoles` added to `APIKeyForbiddenCollections` (#79a). |
| `apis/base.go` | `bindOrgsApi(app, apiGroup)` after `bindWebhooksApi` (#79a). |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` | System collection count +3 (`_orgs`, `_orgMembers`, `_orgRoles`, #79a); the paging scenario's page 2 now starts at `_orgs`, then `_fieldKeys`. The conductor reconciles the count across agents. |
| `ui/src/router.js`, `ui/src/store.js`, `ui/src/main.js`, `ui/src/css/_main.css` | `#/orgs` route and nav entry, form modal import, `orgs.css` import (#79a). |
| `core/base.go` | One call, `app.registerInvitationHooks()` (file `core/invitation.go`: validate hook and the daily expiry/cleanup cron `__pbInvitationCleanup__` at 05:13), after `app.registerOrgHooks()` (#79b). |
| `core/apikey.go` | `_invitations` added to `APIKeyForbiddenCollections` (#79b). |
| `apis/base.go` | `bindOrgsPages(app)` after `bindPasskeysPage(app)` (#79b). The invitation and tag routes are bound from `bindOrgsApi` (`apis/orgs.go`, fork-owned). |
| `apis/collection_test.go`, `apis/collection_import_test.go` | System collection count +1 (`_invitations`, #79b): total 36; the paging scenario now reads page 3 (page 1 is `_invitations` and one org collection, page 2 the other two, page 3 starts at `_fieldKeys`). The conductor reconciles the count across agents. |
| `core/audit_model.go`, `core/audit_admin.go` | `AuditActor.OrgId` (written to `meta.orgId`) and the `scim` actor type, in the two places that copy the actor onto an entry (#79c). |
| `core/apikey.go` | `_scimTokens`, `_scimGroups` added to `APIKeyForbiddenCollections` (#79c). |
| `apis/base.go` | `bindSCIMApi(app, pbRouter)` after `bindOrgsApi` (#79c): the `/scim/v2` routes, bound on the router so the default middlewares apply. |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` | System collection count +2 (`_scimTokens`, `_scimGroups`, #79c): total 38; the paging scenario now reads page 4 (page 1 is the two SCIM collections, page 2 `_invitations` and an org collection, page 3 the other two, page 4 starts at `_fieldKeys`). The conductor reconciles the count across agents. |
| `ui/src/orgs/pageOrgs.js` (fork-owned) | Invitations table, invite/resend/revoke and a link to the hosted org page (#79b). `ui/dist` is not rebuilt on the #79b branch. |
| `oidc/` (fork-owned) | `oidc/orgs.go` (new) plus small hunks in `claims.go`, `client.go`, `login.go`, `oidc.go`, `store.go`, `admin.go`: scope `orgs`, org-bound clients (#79a). Migration `1780001000_add_orgs.go` also adds `_oauthClients.org`. |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` | System collection count +1 (`_oauthDeviceCodes`, #96): total 39. The paging scenario (page 4, sorted by `-created`) still contains `_fieldKeys`. The conductor reconciles the count across agents. |
| `oidc/` (fork-owned), `migrations/1780001300_add_oidc_device.go`, `core/oauth_collections.go` | Account chooser (#94: `oidc/chooser.go`, multi-account `oidc/sso.go`) and device authorization grant (#96: `oidc/device.go`, `_oauthDeviceCodes`, `_oauthClients.allowDeviceFlow`). Nothing upstream-owned except the three count tests above. `ui/src/oidc/oidcClientModal.js`, `pageOidc.js` (fork-owned) get the device-flow flag. Zitadel quirk added: the library does not retry `ErrDuplicateUserCode`, and its `DeviceAuthorizationState` has no room for `sid`/`acr`, so `device.go` keeps them in a pointer-keyed side map (`deviceExtras`); the library also checks a device poll's client credentials after the authorization state, so `deviceNeedsClientAuth` guards confidential clients. After bumping `zitadel/oidc`, run `go test ./oidc` (`TestDeviceFlow*`). |
| `core/record_field_resolver_runner.go` | One hunk in `finalizeActivePropsProcessing`, right after the hidden-field check: `checkEncryptedFieldFilterable(field)` rejects `encryptedText` fields in every filter, sort and API rule (#75). The only way to cover rules and relation traversal; client filters alone could be pre-validated in the handler, rules could not. |
| `apis/record_crud.go` | `recordList`: `encryptedFieldFilterError(err, collection)` added to the `firstApiError(...)` call so a filter or sort on an encrypted field is a clear 400 (#75). The search package flattens resolver errors into strings. |
| `pocketbase.go` | `Start()` registers `cmd.NewKeysCommand(pb)`; `skipBootstrap` returns true for every `keys` subcommand: `keys check` never opens or migrates the database, and the maintenance commands (`rotate`, `rewrap`, `convert`, `strict`, `prune`, `status`) first look for a live server and then call `Bootstrap()` themselves (#75). |
| `apis/base.go` | One line in `NewRouter`: `bindFieldKeysApi(app, apiGroup)` (#75 M3). |
| `entrypoint.sh` | `preflight_field_keys`, called from `run_serve` before `acquire_single_writer` (#75, fork-owned file, prod-critical). Tests: `scripts/test_entrypoint_keys_preflight.sh`. |
| `core/audit_model.go` | `buildRecordAuditEntry` redacts every encrypted field (`encryptedText`, `encryptedJSON`) by type, via `IsEncryptedFieldType` (#75). |
| `ui/src/main.js`, `ui/src/records/recordsList.js` | `encryptedText` and `encryptedJSON` init imports; the table header ignores clicks on a field type with `sortable: false` (#75). |
| `apis/collection_test.go`, `apis/collection_import_test.go`, `core/collection_query_test.go` | System collection count 24 -> 25 for `_fieldKeys` (#75); the paging/sorting scenario expects `_sessions` and `_webhookDeliveries` on page 2. The conductor reconciles the count across agents. |
| `plugins/jsvm/internal/types/generated/types.d.ts` | Needs `make jstypes` for `EncryptedTextField`, `EncryptedJSONField` and the key source loader (not regenerated on the #75 branch: the generator rewrote about 16k unrelated lines). |

Fork-only files for #79b (invitations): `core/invitation.go`, `core/org_tags.go`, `migrations/1780001100_add_invitations.go`, `mails/invitation.go`, `apis/invitations.go`, `apis/orgs_tags.go`, `apis/orgs_pages.go`, `apis/orgs_pages/` (embedded hosted page assets), their tests (`core/invitation_test.go`, `apis/invitations*_test.go`, `apis/orgs_pages_test.go`) and the invitations section of `docs/orgs.md`. Sync checks: `grep -n registerInvitationHooks core/base.go`, `go test -run 'Invitation|OrgTags|OrgAdminPage|OrgPages|HostedPages' ./core/ ./apis/`.

Fork-only files for #75 (field encryption): `tools/keys/`, `core/field_keys.go`, `core/field_keys_ops.go`, `core/field_sealed.go`, `core/field_encrypted_text.go`, `core/field_encrypted_json.go`, `migrations/1780000800_add_field_keys.go`, `migrations/1780000900_field_keys_strict.go`, `apis/field_encrypted.go`, `apis/field_keys.go`, `apis/apikey_auth.go` (denies `/api/field-keys` to API keys), `cmd/keys.go`, `cmd/keys_rotate.go`, `cmd/keys_lock_unix.go`, `cmd/keys_lock_other.go`, `scripts/test_entrypoint_keys_preflight.sh`, `ui/src/fields/encryptedText/`, `ui/src/fields/encryptedJSON/`, `ui/src/settings/fieldkeys/`, `docs/field-encryption.md`. UI files outside those directories: `ui/src/main.js` (field type imports), `ui/src/router.js` and `ui/src/store.js` (the Encryption keys settings page, #75 M3). Sync checks: `grep -n registerFieldEncryptionHooks core/base.go`, `grep -n checkEncryptedFieldFilterable core/record_field_resolver_runner.go`, and `go test -run 'EncryptedText|EncryptedJSON|FieldKeys|KeysCheck|EncryptedField|RotateFieldKeys|Rewrap|Convert|Keys' ./core/ ./apis/ ./cmd/ ./tools/keys/`. The field relies on `Record.originalData` (read via `GetRaw` fallback, copied by `Original()`), `newRecordFromNullStringMap` calling `PrepareValue` after the `id` field, and `Record.dbExport` calling `DriverValuer`; the tests above catch a change in any of them.

Fork-only files for #78 (backup encryption): `tools/backupenc/` (the chunked AES-256-GCM container), `core/backup_encrypt.go` (+ `_test.go`), `cmd/backups.go` (+ `_test.go`), `apis/backup_encrypt_test.go`, `docs/backup-encryption.md`. The format is specified in the doc and pinned by `go test ./tools/backupenc`; the doc's Python decryptor was run against a Go-written file when it was written.

Fork-only files for #91: `core/settings_captcha.go`, `tools/captcha/`, `tools/telemetry/captcha.go`, `apis/captcha.go`, `apis/rate_limit_store.go`, `ui/src/auth/captcha.js`, `ui/src/settings/captcha/`. Fork-owned files touched: `apis/record_auth_with_webauthn_login_begin_limit.go` (its two limiters are persistent, rule names prefixed `webauthn:` so a Settings reload does not reset them), `apis/passkeys_page.go` (CSP builder, `getCaptchaToken` client option and widget loader), `apis/apikey_auth.go` and `apis/record_auth_totp.go` (unchanged; they reach the persistent store through `checkRateLimit`).

Fork-only files for #95: `core/apikey.go`, `migrations/1780000400_add_api_keys.go`, `apis/apikey_auth.go`, `apis/apikeys.go`, `ui/src/settings/apikeys/`. `core/audit_model.go` (fork-owned) gained `AuditActor.APIKeyId` and the `_apiKeys` lastUsed noise rule.

Fork-only files for #93: `core/session.go`, `core/ban.go`, `migrations/1780000600_add_sessions_bans.go`, `apis/sessions_auth.go`, `apis/sessions.go`, `ui/src/records/recordSessionsModal.js`. Fork-owned files touched: `core/apikey.go` (a banned owner's keys fail), `apis/apikey_auth.go` (`sessions` and `bans` routes are denied to keys), `apis/record_auth_with_webauthn_stepup.go` (the step-up keeps the sid) and `apis/record_auth_with_webauthn_discoverable.go` (session label).

Fork-only files for TDP-1076 (per-collection WebAuthn RP ID): `apis/webauthn_rp.go`, `core/webauthn_rpid.go`, `migrations/1780090500_add_webauthn_rpid.go`, `docs/passkey-domains.md`. Fork-owned files touched: `apis/record_auth_with_webauthn.go` (`initWebAuthn` became `initWebAuthnFor(app, collection)` in `webauthn_rp.go`; `loadUserCredentials` became `loadUserCredentialsFor`, which returns only the credentials usable under the collection's RP ID; register-finish stamps `rpId`; the credential list reports `rpId` and `usable`), `apis/record_auth_with_webauthn_stepup.go`, `apis/record_auth_with_webauthn_discoverable.go`, `apis/record_auth_passkey_reset_confirm.go` (stamps `rpId`; still deletes every credential of the account), `apis/apikeys.go` (the passkey count that demands a step-up counts usable passkeys only), `core/webauthn_credential_model.go` (`RPId`/`SetRPId`). The only upstream-owned file is `core/collection_model_auth_options.go` (row above).
| `apis/record_helpers.go` | `checkMFA` rewritten for per-account TOTP enforcement (`core.HasActiveTOTP`, passkey exemption, TOTP required as the second factor for enrolled accounts, zero-duration guard `mfaSessionDuration`); the 401 MFA body is built by `mfaRequiredBody` (adds `"totp": true`) (#90). |
| `apis/record_auth.go` | One line: `bindTOTPApi(sub)` (#90). |
| `core/base.go` | One line: `app.registerTOTPHooks()` (#90). |
| `core/base.go` | Three calls in `registerBaseHooks`, after `app.registerTOTPHooks()`: `app.registerPastoralHooks()` (#86), `app.registerPastoralExpiryHooks()` (#86-5) and `app.registerPastoralVaultHooks()` (#86-6). Re-add all three if upstream rewrites that list; `go test -run Pastoral ./core/ ./apis/` fails without them. |
| `cmd/superuser.go` | One line: `superuserTOTPDisableCommand` registered (#90). |
| `core/collection_query_test.go`, `apis/collection_import_test.go`, `apis/collection_test.go` | System collection counts 18 to 19 and `_totps` in the list (#90). Other batch-3 collections add to these counts too. |

| `core/settings_model.go` (#97) | `MetaConfig.DefaultLanguage` and `LanguageField` (+ `Validate` lines, defaults `en` / `lang` in `newDefaultSettings`). The exact-JSON snapshots in `core/settings_model_test.go` carry `"defaultLanguage":"","languageField":""`. |
| `mails/record.go` (#97) | `resolveEmailTemplate` takes the email `kind` and starts with `emailTemplate = localizeTemplate(...)`; the six `SendRecord*` callers pass `core.EmailKind*`. A template that is still the English default is replaced by the catalog version in the recipient's language; a customized one is never touched. Upstream template defaults (`core/collection_model_auth_templates.go`) are **not** edited: `core/email_template_defaults.go` exposes them by kind. After a sync, if upstream changes a default template's wording, update `email.*` in `tools/i18n/locales/en.json` (the test `TestEnglishBuiltinsEqualTheStoredDefaults` fails until they match) and the translations. |
| `mails/record.go`, `mails/record_test.go` | `resolveEmailTemplate` calls `hostedConfirmLinks` (fork-only `mails/hosted_links.go`) right before `Resolve`: for app collections the verification, password reset and email change links go to the public pages `{APP_URL}/auth/confirm-.../{TOKEN}` (`apis/account_pages.go`, bound from `apis/base.go`) instead of the admin UI (`/_/#/auth/confirm-...`), which an edge gateway guarding `/_` intercepts. Superusers keep the admin UI; the passkey reset link goes to `/auth/confirm-passkey-reset/{TOKEN}` too (hosted page in `apis/account_pages.go`; the default templates in `core/` and `mails/localized.go` still carry the admin UI link and are rewritten at send time, like the other three). `mails/record_test.go`'s three link expectations were changed to the hosted path, and the English i18n goldens follow. `TestConfirmLinksOpenTheHostedPages`, `TestAccountPagePasskeyResetScript`, e2e `76-passkey-reset-page.spec.ts`. |
| `plugins/jsvm/internal/types/generated/types.d.ts` (#97) | `MetaConfig` gained the two fields (regenerate with `make jstypes`). |

Fork-only files for #78: `core/backup_verify*.go`, `core/diskfree_*.go`.

Fork-only files for #97 (localization): `tools/i18n/` (catalog engine, `locales/*.json`), `core/i18n.go`, `core/email_template_defaults.go`, `mails/localized.go`, `apis/pages_i18n.go`, golden files in `{apis,oidc,mails}/testdata/i18n_golden/`, `docs/localization.md`. The fork's own hosted pages (`apis/passkeys_page.go`, `apis/orgs_pages*`, `oidc/login.go`, `oidc/assets.go`) and `mails/invitation.go` use the catalog. Sync checks: `go test ./tools/i18n/ ./mails/ -run 'Catalog|Builtin|English|Localized'` and `go test -run 'English|Localized' ./apis/ ./oidc/`. New end-user strings go into `en.json` first, then every other locale (the catalog tests fail on a missing key, a lost `{placeholder}` or changed markup).

Fork-only files for #90 (TOTP): `tools/security/totp.go`, `core/totp_model.go`, `migrations/1780000300_add_totps.go`, `apis/record_auth_totp.go`, `cmd/superuser_totp.go`, `ui/src/settings/security/`. `core/audit_model.go` (fork file) skips the `lastStep` replay counter as noise.

### TOTP (authenticator app, #90)

Opt-in per account; deploying changes nobody's sign-in. Data lives in the `_totps` system collection (one row per auth record, every field hidden, no API rules). An enrolled account needs a TOTP code or an unused backup code after its first factor (password, OAuth2, email OTP), even when the collection's MFA is off; passkey sign-in is exempt. TOTP completes the upstream MFA session through `POST /api/collections/{c}/auth-with-totp {mfaId, code}`.

- **Secret storage.** If the settings encryption key env (`PB_ENCRYPTION_KEY`, i.e. `App.EncryptionEnv()`) is set when the secret is stored, it is AES-256-GCM encrypted (`security.Encrypt`) and stored as `enc:<base64>`; otherwise it is stored plain. Plain secrets stay readable after a key is configured. **An `enc:` secret cannot be read without that key**: if the key is removed or rotated, TOTP codes stop working for those accounts (backup codes still work, they are bcrypt hashes) until `superuser totp-disable` is run and the account re-enrolls. Do not rotate the key without planning that.
- **Hidden from the API.** The records API unhides every field for superusers, so `registerTOTPHooks` re-hides all `_totps` fields in an `OnRecordEnrich` handler. Keep that handler on sync: without it any superuser session can read every TOTP secret.
- **Recovery (lost authenticator and backup codes).** Anyone with shell access to the data directory runs `claviger superuser totp-disable <email>` (removes the enrollment and any pending MFA sessions), then signs in with the password and enrolls again. A superuser can also delete the row via the admin UI/API (`_totps`), audited. On Azure Container Apps, run it in the single replica with `/pb_data` mounted.
- **Pitfalls to re-check on sync:** the `checkMFA` hunk above, `grep -n registerTOTPHooks core/base.go`, `go test -run 'TOTP' ./apis/ ./cmd/ ./tools/security/`.
Fork-only files for account deletion with a provider sign-in (`docs/specs/erasure-provider-proof.md`): `core/erasure_hosted.go`, `core/erasure_tokens.go`, `core/erasure_revoke.go`, `core/erasure_pending.go`, `apis/erasure_hosted.go`, `apis/erasure_hosted_page.go`, `apis/erasure_hosted_proof.go`, `apis/erasure_pending.go`, `oidc/keep_script.go`, `apis/oauth2_same_window_redeem.go`, `apis/oauth2_fresh_login.go`, `apis/webauthn_assertion.go`, `apis/orgs_pages/accountdelete.js`, `oidc/account_deletion.go`, `tools/auth/apple_revoke.go`, `migrations/1780090600_add_hosted_erasure.go`, `core/erasure_plan.go`, `core/external_auth_origin.go`, `apis/erasure_hosted_end.go`, `apis/erasure_hosted_code.go`, `mails/erasure_code.go`, `migrations/1780090800_add_external_auth_origin.go` and tests. `oauth2Submit` in `apis/record_auth_with_oauth2.go` has three lines (`foundBy`, `createdHere`, `core.SetExternalAuthOrigin`): they mark the link that created an account and keep the date and the mark when an unverified account is linked anew to the same identity. When a merge changes which links are deleted there, `foundBy` must still be the link the sign-in was found by, taken before `optExternalAuth` is set to nil, and `createdHere` must be set only where the account is created (tests: `TestExternalAuth*` in `apis/`). Another upstream file has a hunk: `recordAuthResponse` in `apis/record_helpers.go` calls `pendingErasureSignIn` before `checkNotBanned` (tests: `TestPendingErasure*`). `apple_revoke.go` adds `RevokeToken` to upstream's `Apple` type and derives the revoke address from its `TokenURL()`, so check it when a merge changes `tools/auth/apple.go`. `plugins/jsvm/internal/types/generated/types.d.ts` has the new `ErasureConfig`/`ErasureResult` fields by hand.
Fork-only files for a demanded new sign-in at a provider (`docs/oidc.md`, "A new sign-in at a provider"): `apis/oauth2_fresh_login.go` (what each provider is asked and how its answer is read), `apis/oauth2_fresh_demand.go`, `apis/sso_fresh.go`, `sso/fresh.go`, `oidc/fresh.go` and tests. What a session knows about its sign-in (`amr`, `provider_auth_time`): `core/session_facts.go`, `apis/sign_in_facts.go`, `oidc/authn_context.go`, `migrations/1780090700_add_sign_in_facts.go` (hidden fields on `_sessions` and `_mfas`); `migrations/1780090710_oidc_client_require_fresh.go` is the client setting `requireFreshSignIn`.

Fork-only files for #71 (OpenID Connect provider): `oidc/` (provider wiring `oidc.go`, `store.go`, `client.go`, `keys.go`, `claims.go`, `login.go`, `assets.go`, `admin.go`, `hooks.go`, `command.go` and tests), `core/oauth_collections.go`, `migrations/1780000700_add_oidc.go`, `docs/oidc.md`, `ui/src/oidc/`, `ui/src/css/oidc.css`. #114 adds `oidc/ratelimit.go`, `oidc/sso.go`, `migrations/1780000710_add_oidc_sso.go`, `apis/captcha_export.go`, `apis/rate_limit_fixed.go` (`apis.FixedWindowLimiter`, the exported face of the persistent limiter; `rate_limit_store.go` treats its `ext:` rules like `webauthn:` ones, which a Settings reload does not reset), `docs/oidc-conformance.md`, `scripts/oidc-conformance-instance.sh` and `.forgejo/workflows/oidc-conformance.yml` (manual only). The provider routes must use explicit methods, never `Router.Any`: a method-less pattern conflicts with the `GET /{path...}` catch-all of `examples/base` and panics the mux at start (`newEnv` in `oidc/helpers_test.go` registers that catch-all so a regression fails the tests). The provider imports `apis` (`SessionIdFromRequest`, `HasFreshPasskey`, `RequireSuperuserAuth`), so it is registered from `pocketbase.go`, not from `apis/base.go` (that would be an import cycle).

Fork-only files for #77 (webhooks): `core/webhooks*.go`, `migrations/1780000500_add_webhooks.go`, `apis/webhooks*.go`, `tools/telemetry/webhooks.go`, `ui/src/webhooks/`, `ui/src/css/webhooks.css`, `docs/webhooks.md`. Sync checks: `grep -n registerWebhookHooks core/base.go` and `go test -run Webhook ./core/... ./apis/...`. The enqueue handler is on `OnAuditEntry`, so it depends on the audit guards above staying intact; `OnRecordEnrich` on `_webhooks` re-hides the secrets after the records API un-hides every field for superusers.

### Postgres dialect seam (#106, experimental)

Fork-only files: `tools/dialect/` (the `Dialect` interface and the SQLite and Postgres implementations, `postgres_search.go` for the M2 filter/JSON/strftime SQL), `tools/search/dialect.go` and `tools/search/token_functions_dialect.go` (the filter layer's dialect hooks and the Postgres `strftime()`/`geoDistance()`), `core/record_field_resolver_dialect.go`, `core/view_dialect.go`, `core/validators/db_postgres.go` (+ `_stub.go`), `apis/record_crud_dialect.go`, `core/dialect.go`, `core/db_connect_postgres.go` (+ `_stub.go` for the `no_default_driver` tag), `core/db_connect_aux.go`, `tests/pgtests/`, `scripts/pgembedded/` (separate Go module), `docs/datastores.md`, the `postgres` job in `test.yml`. Design: `docs/spikes/106-postgres.md`.

The rule: SQLite behavior and SQL text are unchanged, and every engine-specific piece asks the dialect (`core.DialectOf(app)`, `dialect.Of(db)`). The hunks in upstream-owned files are one-line dialect calls except where noted. After a sync, re-check each file below, and `grep -rn 'sqlite_master\|sqlite_schema\|PRAGMA\|randomblob\|strftime\|rowid' --include='*.go' core apis migrations tools | grep -v _test` for raw SQL upstream added (it needs a dialect call or a Postgres equivalent). Then run `go test -tags postgres ./tests/pgtests/...` (see `docs/datastores.md`).

| File | Fork change | Re-check on sync |
| --- | --- | --- |
| `core/base.go` | `BaseAppConfig.AuxDBConnect` (appended field); `NewBaseApp` calls `applyEnvDBConfig` before defaulting `DBConnect`; `initDataDB` opens a second (write) pool only when `dialect.SeparateWritePool()`; `initAuxDB` uses `app.auxDBConnect()`; the `__pbDBOptimize__` cron calls `Checkpoint`/`Optimize` of the dialect instead of `PRAGMA`. About 25 lines. | New fields in `BaseAppConfig`, other `PRAGMA` calls. |
| `core/db_table.go` | `TableColumns`, `TableInfo`, `TableIndexes`, `hasTable` and `vacuum` delegate to the dialect (the SQLite bodies moved to `tools/dialect/sqlite.go` unchanged). `TableInfoRow` is now an alias of `dialect.TableInfoRow` (declared in `core/dialect.go`). | The moved SQLite queries still match upstream's. |
| `core/field_*.go` (13 files) | `ColumnType()` returns a dialect column definition (`dialectOf(app).TextColumn()` etc.). One line each, two in the fields with a single/multiple variant. | A new field type or a changed column type: update `tools/dialect` for both engines. |
| `core/collection_record_table_sync.go` | Hidden columns on create; `Optimize` instead of `PRAGMA optimize`; `ConvertMultiplicity` hook ahead of the SQLite view-drop strategy; `createCollectionIndexes` renders the index with `BuildIndex` inside `Try`. About 20 lines. | The single/multiple conversion and index sync logic. |
| `core/collection_validate.go` | The "index name used by another collection" probe calls `IndexOwner`. | |
| `core/collection_query.go` | `FindAllCollections` orders by `RowOrder()` (`rowid ASC` on SQLite). | |
| `core/migrations_runner.go` | The `_migrations.applied` type comes from `Int64Type()` (Postgres INTEGER is 32 bit); `Up` takes the migrations advisory lock first. | |
| `migrations/1640988000_init.go` | `_collections` and `_params` DDL assembled from dialect fragments (byte for byte the old SQL on SQLite); `hiddenColumnsDDL`. | Column list of `_collections` / `_params`. |
| `migrations/1778828400_normalize_indexes.go` | Returns early unless SQLite. The v0.23 migrations already return early on a fresh database. | |
| `go.mod`, `go.sum` | `github.com/jackc/pgx/v5` (pinned) and its dependencies. | |

**M2 (records, filters, sorting, views).** `tools/dbutils/json.go` and `tools/search/token_functions.go` are untouched: the SQLite dialect calls the former and the SQLite filter functions stay the reference. The Postgres filter SQL comes from the dialect; the resolver's app selects it (`RecordFieldResolver.Dialect()`, `search.DialectProvider`). Upstream-owned hunks:

| File | Fork change | Re-check on sync |
| --- | --- | --- |
| `tools/search/filter.go` (+39 -21) | `buildResolversExpr` and `resolveEqualExpr` take the dialect (first argument); `IS`/`IS NOT`, `LIKE`, the text cast of the operands and `COALESCE` go through it (byte for byte the old SQL on SQLite, pinned by `dialect_sqlite_golden_test.go`); `adaptJSONOperands` runs first; the `true`/`false` identifiers and filter functions are looked up through the dialect; the multi-match structs carry the dialect and the `JSONB` flag. | **A new operator, modifier or `TokenFunctions` entry upstream needs a Postgres decision** (a function that is not in `builderTokenFunctions` runs its SQLite SQL on Postgres). Any new raw SQL in `resolveEqualExpr`/`buildResolversExpr`. |
| `tools/search/sort.go` (+6 -1), `provider.go` (+9), `multi_match_subquery.go` (+3), `simple_field_resolver.go` (+4) | `OrderTerm` / `JSONOrderTerm` for the sort terms; the default order hook (`DefaultOrderProvider`); `ON TRUE` for joins without a condition; `ResolverResult.JSONB`. | New fields on `ResolverResult`, new sort keywords, changes to how `Exec` builds the count query (it must still reset `Distinct`, `GroupBy` and `OrderBy`, which the Postgres `GROUP BY` rewrite relies on). |
| `core/record_field_resolver_runner.go` (+36 -16) | Every `dbutils.JSONEach/JSONExtract/JSONArrayLength` and `json_each(...)` goes through `r.resolver.Dialect()`; the `JSONB` flag on JSON results; multiple values compared as text (`AsText`); the `:lower` modifier. | **Any new `dbutils.*` or `json_*` call in the runner.** New modifiers. |
| `core/record_field_resolver.go` (+3 -8) | The join loops call `r.leftJoin`; `updateQueryWithDeduplicateConstraint` calls `r.groupJoinedOrderBy` (Postgres: `DISTINCT` plus a joined `ORDER BY` becomes `GROUP BY id` with `ARRAY_AGG` sort terms). | The dedupe logic, `UpdateQuery`. |
| `core/record_query.go` (+6 -1) | `NoCaseEqual` for the email lookup; the default order in `FindRecordsByFilter`. | |
| `core/view.go` (+8 -5), `core/collection_query.go` (+1 -1) | `SubqueryAlias()` after the derived tables of `SaveView`, `DryRunView` and `normalizeViewQueryId`; field type inference for unknown view columns (`defaultViewFieldForColumn`). | The view query wrapping, `CreateViewFields`. |
| `core/record_model.go`, `core/record_query_expand.go`, `core/field_text.go` | `dialectOf(app).JSONEach(...)`, `NoCaseEqual(...)`. One line each. | |
| `core/validators/db.go` (+5) | `NormalizeUniqueIndexError` first asks `normalizePostgresUniqueError` (the pgx unique violation detail names the columns). | |
| `apis/record_crud.go` (+1 -1), `apis/record_auth_with_password.go`, `apis/record_auth_with_oauth2.go` | `dummyRecordSelect` (typed dummy record of the create rule); `NoCaseEqual`. | New `COLLATE NOCASE` or `SELECT {:p} AS col` constructs. |
| `tools/dialect/postgres.go` | The `C` collation of text columns. | |

After a sync, also run `go test ./tools/search -run 'Golden|PostgresFilterSQL'` (SQL text of both dialects), `go test -tags postgres ./tests/pgtests/...` (the differential suite) and grep for the constructs above. `core/log_query.go` is the auxiliary db and stays SQLite.

**M3 (migrations, import/export, backups) and M4 (fork features, test harness).** Fork-only files: `apis/sql_dialect.go`, `tests/app_postgres.go`, `tests/postgres_harness_test.go`, `tests/postgres_skip.txt`, `scripts/test_postgres_suites.sh`, `tests/pgtests/{sql_api,backup,import_export}_test.go`. Upstream-owned hunks:

| File | Fork change | Re-check on sync |
| --- | --- | --- |
| `apis/sql.go` (+22 -3) | `isWriteQuery` / `sqlTouchesAuditLog` (apis/sql_dialect.go) replace the prefix guess and the audit substring check; the write path is a closure (`runWrite`) so a Postgres read that the server refuses as a write (SQLSTATE 25006) can take it; reads go through `runReadQuery` (a READ ONLY transaction on Postgres). The SQLite statements are unchanged. | New write prefixes in `knownWriteQueryPrefixes` (add to `postgresWriteKeywords` too); the audit guard text. |
| `apis/realtime.go`, `apis/record_helpers.go`, `core/settings_model.go` | Read audit (#86): `bindAuditReadHooks(app)` in `bindRealtimeApi`; a `readAudited` guard and `auditRealtimeRead` call in `realtimeBroadcastRecord`; `auditExpandRead` after the find in `expandFetch`; `AuditConfig.ReadCollections` and its check in `Settings.PostValidate`. Exact-JSON assertions in `core/settings_model_test.go` carry `"readCollections":[]`. | Run `go test -run 'TestAuditRead' ./apis/` |
| `apis/backup.go` (+7) | `backupRestore` answers 400 when the database is not SQLite. | |
| `apis/health.go` (+2 -1) | `data.database` for superusers (the admin UI backups notice). | |
| `apis/collection.go` (+1 -1) | `collectionsList` gives its `SimpleFieldResolver` the dialect (`WithDialect`): without it `system=false` is sent as a number to a boolean column. | New `SimpleFieldResolver` users on tables other than the aux db. |
| `tools/search/simple_field_resolver.go` (+29) | `WithDialect`, `Dialect()`, `DefaultOrder()` on the resolver. | |
| `core/backup_create.go` (+41 -22) | The `VACUUM INTO` copy of `data.db` (and its manifest/exclude lines) is the `else` branch of a dialect check, so the block is **re-indented**: use `git diff -w` when merging. On Postgres the data database is skipped and the manifest gets `dataDatabase`; the `PRAGMA wal_checkpoint` of the data db is `Checkpoint()`. | Changes inside the data.db copy block; a new database file added to the archive. |
| `core/backup_restore.go` (+7) | Refuses when the database is not SQLite. | |
| `core/backup_verify.go` (+31 -1, fork-only file) | `BackupManifest.DataDatabase`/`Note`; a Postgres archive without `data.db` is `skipped`. | |
| `core/view.go` (+10 -3), `core/db_table.go` (+2 -1) | `DropSuffix()` on `DROP VIEW` / `DROP TABLE`; `SaveView` detaches and recreates the dependent views (`DetachDependentViews`). | Any other `DROP` of a table or view. |
| `core/field_encrypted_*.go`, `core/telemetry.go`, `core/db_connect_postgres*.go`, `cmd/keys.go`, `tools/telemetry/db.go` | Fork-only files: the plain text column from the dialect; the instrumented Postgres connection; `keys check` reads Postgres (`CLAVIGER_DB_URL`) read only; `db.system.name` follows the driver. | |
| `migrations/1640988000_init.go` (+8 -1) | `_params.value` is `TEXT` on Postgres (an encrypted settings value is not JSON). | |
| `tools/dialect/postgres.go` | `PortableIndex` (`TableIndexes` returns the backtick form); `ConvertMultiplicity` leaves a column that already has the target type alone. | |
| `tests/app.go` (+14) | `pgCleanup` on `TestApp`, and `preparePostgres(&config, srcDataDir, tempDir)` ahead of `NewBaseApp`. The tests dir is upstream's helper package. | A rewritten `NewTestAppWithConfig`. |
| `.forgejo/workflows/test.yml` | The `postgres` job runs `scripts/test_postgres_suites.sh` after `tests/pgtests`. | |
| `ui/src/settings/backups/pageBackupsSettings.js` (+41 -1), `ui/dist` | The Postgres notice (`health.data.database`). `ui/dist` rebuilt. | |

Upstream test files were touched only for fork-owned behaviour: none of the upstream tests changed (the SQLite specific ones are in `tests/postgres_skip.txt`). Fork test files that wrote SQLite SQL now use `{{table}}` / `[[column]]` placeholders, `core.DialectOf(app).Checkpoint` and `tests.CompactJSON` (JSONB renders `{"a": 1}`). After a sync run `scripts/test_postgres_suites.sh`: a new upstream test that asserts SQLite SQL goes into `tests/postgres_skip.txt` with its reason (or is fixed), never into a silent skip.

**M5 (`claviger migrate-db`) and M6 (CI matrix, skip list).** Fork-only files: `cmd/migrate_db.go`, `cmd/migrate_db_verify.go`, `cmd/migrate_db_test.go`, `scripts/test_migrate_db_smoke.sh`, `scripts/pgdb/` (create or drop a database without psql). Upstream-owned hunks:

| File | Fork change | Re-check on sync |
| --- | --- | --- |
| `pocketbase.go` (+9) | `Start()` registers `cmd.NewMigrateDBCommand`; `skipBootstrap()` returns true for `migrate-db` (it opens the SQLite source read only and bootstraps the target itself, so the eager bootstrap must not migrate either). | A rewritten `Start()` or `skipBootstrap()`. |
| `core/field_{autodate,date,editor,email,file,geo_point,json,number,password,relation,select,text,url}_test.go` (13 files, one line each) | `ColumnType` tests compare against `tests.ColumnType(expected)`, which translates the SQLite definition for Postgres. | An upstream change of a field's column type: update the expected string, and `tools/dialect` for both engines. |
| `core/collection_query_test.go`, `core/db_test.go`, `plugins/jsvm/binds_test.go` (one line each) | The statement text is compared through `tests.NormalizeQuotes` (Postgres quotes with `"`). | |
| `core/view_test.go` | The temp view check asks `information_schema.views` on Postgres. The cases of `TestDeleteView` are subtests, so that `tests/mysql_skip.txt` can name one. | |
| `tests/app_postgres.go` | `ColumnType` and `NormalizeQuotes` helpers. `adaptFixtureValue` mirrors `adaptSQLiteValue` in `cmd/migrate_db.go` (the `tests` package cannot import `cmd`: its tests import `tests`). | Change both together. |
| `tests/postgres_skip.txt` | 35 entries down to 16. | A new upstream test that asserts SQLite SQL goes here with its reason. |
| `.forgejo/workflows/test.yml` | The `postgres` job is a matrix (`pg`: 16.15, plus 17.11 off pull requests) and has the migrate-db smoke step. The service image tags are bumped by hand. | The job name changed to `postgres <version>`: update required status checks if any name `postgres`. |
| `scripts/pgembedded/main.go` | `EPG_VERSION` (16 or 17). | |

`migrate-db` reads the stored `_collections` rows and the system migration list (`core.SystemMigrations`): after a sync that adds a system migration or changes how `ImportCollections` treats system collections, run `go test ./cmd -run MigrateDB` against a Postgres (`CLAVIGER_TEST_PG_URL`). The `_migrations`, `_params` and `_collections` handling in `copyTable` / `copyMigrations` follows the upstream table layout.

### CockroachDB and MySQL (#106)

CockroachDB is the Postgres dialect with a flag (`postgresDialect{crdb: true}`, `tools/dialect/cockroach.go`); MySQL is its own dialect (`tools/dialect/mysql.go`, experimental). Fork-only files: `tools/dialect/{cockroach,mysql,mysql_index,ddl_commit}.go`, `core/db_connect_mysql.go`, `core/collection_delete_ddl.go`, `tests/pgtests/engine_test.go`. Run the tagged suites against both after a sync (commands in `docs/datastores.md`). Upstream-owned hunks added by this work (the rest of the seam is listed above):

| File | Change | Re-check when upstream touches |
| --- | --- | --- |
| `core/db_tx.go` | `runInTransaction` loops: a transaction that the server aborted with a retryable error (CockroachDB 40001, PostgreSQL 40001 and 40P01, MySQL deadlock) runs again, up to `txMaxAttempts`. One attempt (the old code) on SQLite. | `runInTransaction`: keep the loop (now `runInTransactionRetrying`) and the rule that `afterFuncs` run once, for the final outcome only; an attempt that will be retried drops them (`discardAfterFuncs`), but `OnRollback` callbacks (the `MarkAsNew` in `db.go` `create`) still run for every failed attempt, so a retried insert is an INSERT again. `txBackoff` is a variable so tests skip the wait. `TestRunInTransactionRetryingAfterFuncs` and `TestRunInTransactionRetryingRestoresNewState` check it. |
| `apis/batch.go` | Retry and cause logging (#177): `batchProcessor.Process` resets its per-attempt state inside the `RunInTransaction` callback, hands a retryable driver error (found through `ApiError.RawData`) to the retry loop unwrapped, and `logBatchTxFailure` logs one WARN with the SQLSTATE. API keys (audit 2, A2-4): `processInternalRequest` calls `enforceKeyBatchWrite` for a batch sub-request, because only the outer route passes the key scope check. | `Process`: keep the state reset inside the callback and the `IsRetryable` branch in the goroutine, and the captcha cache (`attachCaptchaCache` before the transaction, `beginAttempt` at the top of the callback) so a retry does not verify a single-use captcha token twice. Keep the `enforceKeyBatchWrite` call between the action lookup and the request construction. `TestA2APIKeyCannotWriteAuthRecordsInABatch` catches a lost hunk |
| `core/collection_model.go` | `onCollectionDeleteExecute`: the first statement of the transaction body hands over to `deleteCollectionDDLLast` when the dialect is a `DDLCommitter` (MySQL: the DROP commits, so it comes last). Every other engine runs upstream's body unchanged. | The body of the delete transaction: keep the hand-over first, and mirror a new check in `deleteCollectionDDLLast`. |
| `core/collection_record_table_sync.go` | `dialect.BuildIndexFor` instead of `BuildIndex` (MySQL reads the column types); `DropIndexIfExists` instead of the raw `DROP INDEX IF EXISTS`; `FinishIndexDrops` at the end of `createCollectionIndexes`. | Index creation and drop code, `ConvertMultiplicity`. |
| `core/collection_query.go`, `core/household.go` | `CAST(... AS TEXT)` takes the type from `TextCastType()` (MySQL: `CHAR`). | New raw `CAST(.. AS TEXT)`. |
| `core/validators/db.go`, `core/record_model.go`, `forms/record_upsert.go` | `normalizeMySQLUniqueError` after the Postgres one (`db_postgres.go`, `_stub.go`); `NormalizeUniqueIndexError` takes the collection's index definitions as a variadic last argument (MySQL names the violated index, not its columns), both callers pass them. | `NormalizeUniqueIndexError` and its callers. |
| `core/multireplica.go` | The refusal names the engine. | |
| `core/backup_create.go`, `core/backup_verify.go` | The manifest note names the engine's backup tool (`backupTool`); the verify skip accepts any non-SQLite `dataDatabase`. | |
| `tools/search/filter.go` | `nullSafeCompare` (MySQL `<=>`) in the two direct comparisons of `resolveEqualExpr`; `noRows` replaces the two `NOT EXISTS (SELECT 1 ...)` of the multi match expressions (MySQL: `0 = (SELECT COUNT(*) ...)`, because `NOT EXISTS` over a correlated derived table with an outer join is wrong in MySQL 8.4). Byte for byte the old SQL on SQLite and PostgreSQL. | New operators and multi match code. |
| `tools/search/dialect.go` | `adaptJSONOperands` types a NULL parameter and a NULL literal that is compared with a parameter (CockroachDB cannot infer the type of two placeholders). | |
| `tools/search/sort.go` | `@random` asks the dialect (`RAND()` on MySQL). | |
| `migrations/1640988000_init.go`, `migrations/1717233557_v0.23_migrate2.go` | `AdaptDDL` rewrites the hand written DDL for MySQL; `_collections.type` is `VARCHAR(100)` there; the pre 0.23 index migration does not repeat the index. | New hand written DDL in a system migration: it needs `AdaptDDL` and an indexable key. |
| `cmd/migrate_db.go` | The target scheme may be `cockroach://`. | |
| `tests/app_postgres.go` | MySQL and CockroachDB have no `CREATE DATABASE ... TEMPLATE`: a MySQL test app copies the tables of a template database (`tests/app_clone_mysql.go`), a CockroachDB one builds its database from the fixture (`canTemplate`, `connectFunc`). | |

### libSQL (#106, experimental)

A separate dialect, `libsqlDialect` (`tools/dialect/libsql.go`: the SQLite dialect with `Vacuum`, `Optimize` and `Checkpoint` as no-ops), registered under the name `libsql`. Fork-only files: `tools/dialect/libsql.go`, `core/db_connect_libsql.go` (+ `_test.go`), `tools/libsqlhttp/` (the Hrana over HTTP `database/sql` driver, standard library only, ported in part from the MIT licensed libsql-client-go, NOTICE in `hrana.go`), `tests/app_libsql.go`, `tests/pgtests/libsql_test.go`. No third party client is needed (`go.mod` carries none). Upstream-owned hunks added by this work:

| File | Change | Re-check when upstream touches |
| --- | --- | --- |
| `core/db_connect_postgres.go` | `applyEnvDBConfig` routes `libsql://`, `http://` and `https://` URLs to `LibSQLDBConnect`. | `applyEnvDBConfig`. |
| `core/db_connect_postgres_stub.go` | `LibSQLDBConnect` and `DBAuthTokenEnv` for the `no_default_driver` tag. | |
| `core/backup_create.go` | `backupTool` names the libSQL backup path. | |
| `migrations/1640988000_init.go`, `migrations/1778828400_normalize_indexes.go` | `dialect.IsSQLiteFamily` instead of `Name() == SQLiteName` (libSQL speaks SQLite SQL: JSON `_params` value type, and the pre-v0.23 index repair stays on). | New `Name() != dialect.SQLiteName` checks: decide whether libSQL is meant (SQL level) or not (the local file: backups, restore, replicas). |
| `cmd/keys.go` | `readFieldKeys` skips a libSQL URL instead of handing it to pgx. | |
| `core/collection_model_test.go` | One scenario of `TestCollectionSaveViewWrapping` is skipped on libSQL (`tests.SkipOnLibSQL`). | The scenario table. |
| `tests/app_postgres.go` | `preparePostgres` hands over to `prepareLibSQL` when `CLAVIGER_TEST_DB=libsql`; `fill` is split into `fillFixture(connect)`. | |
| `tests/pgtests/{pg,engine,multireplica,sql_api,strftime,views}_test.go` | `isLibSQLServer`, `freshLibSQLNamespace`, and `skipOnLibSQL` on the tests that assert PostgreSQL specific outcomes. | |

The code that means "a local data.db file" (zip backup and restore, backup verification, several replicas) compares `Name()` with `SQLiteName` and therefore treats `libsql` as a remote engine on purpose.

### SQL Server (#106, experimental)

SQL Server is its own dialect (`tools/dialect/mssql.go`, plus `mssql_builder.go` for the DDL and paging that dbx's mssql builder gets wrong). Fork-only files: `tools/dialect/mssql*.go`, `core/db_connect_mssql.go`. Run the tagged suites against it after a sync (commands in `docs/datastores.md`; `go test -tags postgres ./tests/pgtests/...` with `CLAVIGER_TEST_PG_URL=sqlserver://...&encrypt=disable`). Upstream-owned hunks added by this work (the rest of the seam is listed above):

| File | Change | Re-check when upstream touches |
| --- | --- | --- |
| `core/migrations_runner.go` | `initMigrationsTable` rewrites its `CREATE TABLE IF NOT EXISTS` with `AdaptDDL` (and quotes `file`, a T-SQL keyword) on SQL Server; the `lastAppliedMigrations` ordering expression comes from `appliedOrderExpr()` (`SUBSTRING(CAST(.. AS NVARCHAR) + ..)` there, `SUBSTR(.., 1, 16)` on MySQL, where position 0 gives an empty string, the old `substr(applied\|\|..)` elsewhere). | `initMigrationsTable`, `lastAppliedMigrations`. |
| `core/record_field_resolver.go`, `core/record_field_resolver_runner.go`, `core/session.go` | `TRUE`/`FALSE` literals go through `boolSQL(app, v)` (SQL Server has none; the text is unchanged elsewhere). | New raw `= TRUE` in rules or queries. |
| `core/record_field_resolver_replace_expr.go` | The condition that replaces the `:changed` placeholder is wrapped in `CASE WHEN .. THEN 1 ELSE 0 END` on SQL Server (a condition is not a value there). | `replaceWithExpression`. |
| `core/validators/db.go` | `normalizeMSSQLUniqueError` after the MySQL one (`db_postgres.go`, `_stub.go`). | `NormalizeUniqueIndexError`. |
| `tools/search/filter.go` | The two `'%' \|\| x \|\| '%'` LIKE patterns go through `likeContains` (SQL Server concatenates with `+`). Same text elsewhere. | The LIKE operators. |
| `tools/search/multi_match_subquery.go`, `core/record_field_resolver_dialect.go` | A join without a condition is `OUTER APPLY table alias` on SQL Server (`search.LateralJoin`), `groupJoinedOrderBy` also runs there (GROUP BY every column, `MIN`/`MAX`), and `leftJoin` writes the APPLY. | Multi match subquery building, `registerJoin`. |
| `migrations/1640988000_init.go`, `migrations/1717233557_v0.23_migrate2.go` | `_collections.type` is `NVARCHAR(100)` and the pre 0.23 index migration does not repeat the index on SQL Server, like MySQL. | New hand written DDL in a system migration: `AdaptDDL` rewrites `TEXT`, `VARCHAR(n)`, `BOOLEAN`, `DEFAULT FALSE`, `IF NOT EXISTS`. |
| `core/backup_create.go` | `backupTool` names `BACKUP DATABASE`. | |
| `go.mod` | `github.com/microsoft/go-mssqldb` (pure Go). | |
| `tests/app_postgres.go`, `tests/postgres_harness_test.go` | SQL Server test databases (`withDatabase` sets the `database` parameter, `COLLATE Latin1_General_100_BIN2`, snapshot isolation), the fixture's `OVER()` views get an `ORDER BY`. | |

## CI

| Workflow | File | Runs on |
| --- | --- | --- |
| `Test` | `.forgejo/workflows/test.yml` | PRs to `master`, pushes to `master`, manual. `go test`, golangci-lint, Docker build, `/api/health` smoke test, handover scenarios. PR runs cancel when superseded; master runs never do. |
| `basebuild` | `.github/workflows/release.yaml` | Version tags `v*` and manual only. A tag must be a master commit with a green `forgejo/ci-ok` commit status: Forgejo CI (`test.yml`) posts it to the GitHub mirror after a green master push, and the `gate` job (needed by both the GoReleaser and image jobs) checks it without re-running the suite (#171). The mirror is public and read-only, so this is the only workflow it runs, on GitHub-hosted runners. Builds the UI and runs GoReleaser (a snapshot unless the ref is a tag). |
| `Check Upstream Releases` | `.forgejo/workflows/upstream-check.yml` | Mondays 09:00 UTC and manual. Files an `upstream-sync` issue when upstream has a newer tag than Sync Status. |

A workflow only runs if its file exists on the branch being pushed. Keep that in mind if you ever move a workflow file.

Dependency update PRs are not automated: Dependabot was GitHub-only and the GitHub repo is now a read-only mirror, so `.github/dependabot.yml` is gone. Bump Go modules, npm lockfiles, actions and the pinned service images by hand (or with a sync PR) until a replacement exists.

## History

- **v0.43.0** (2026-12-03): adopted all of v0.42.3..v0.43.0 as Derek picked. **`App.WithContext(ctx)` / `App.Context()`** replaced every `*WithContext(ctx, m)` method, the hook events' `Context` field and the `ctx` parameter of `PreValidate`/`PostValidate`/`ValidateValue`/`ValidateSettings`/`Intercept`; about 165 fork calls were rewritten to `app.WithContext(ctx).Save(m)` and similar, fork hooks read `e.App.Context()`, and `form.SetContext` became `NewRecordUpsert(e.App.WithContext(ctx), ...)`. The audit actor still rides on the context, so `go test -run Audit ./core/... ./apis/...` is the check. The fork's hooks moved into upstream's new `appHooks` struct (`onAuditEntry`, `onMailerRecordPasskeyResetSend`, `onRecordAuthWithWebAuthnRequest`); `core/db_tx.go` keeps the #106 retry loop around `TransactionalContext`. Also: the OAuth2 IP-change confirmation page (fork keeps the `oauth2-done` success/failure page; across replicas an IP mismatch is still refused, not confirmed), the JOIN alias delimiter (kept the dialect's `JSONEachParam`), `golang.org/x/*`, the `noscript` tag and the search dropdown width. Conflicts: `apis/backup_create.go` (kept the #78 encryption-key error), `apis/sql.go`, `core/settings_model.go`, `core/base.go`, `forms/record_upsert.go` (kept the index list in `NormalizeUniqueIndexError`), `ui/.env` (our releases URL, `PB_VERSION` v0.43.0), generated types, `ui/dist` rebuilt.
- **v0.42.3** (2026-11-26): adopted all of v0.41.1..v0.42.3 as Derek picked: the global `rejectUnknownToken` middleware (with a fork exemption, `carriesOwnBearer` in `apis/middlewares.go`: `/scim/v2/*`, `/api/metrics` and `/oidc/*` carry their own bearer and must not be 401'd; `TestCarriesOwnBearer`), the relaxed realtime subscription IP check (#7758) and OAuth2 redirect logging at WARN, the auto `VACUUM` of `auxiliary.db` after a large logs purge and `app.CountLogs()`, `modernc.org/sqlite` 1.62.0 (libc v1.80.1), `golang.org/x/*` bumps, the S3 `CompleteMultipartUpload` error check, the `cron.Stop` race guard, benign network errors logged as INFO, OAuth2 provider reordering, `.jxl`/`.webm` previews, optional `update` channel. Conflicts: Makefile (kept `release` and our targets), README (ours), `ui/.env` (our releases URL, `PB_VERSION` v0.42.3), `ui/src/pb.js` (kept our `getAllOAuth2Providers` wrapper, took upstream's authStore handling), go.mod/go.sum, generated types, `ui/dist` rebuilt.
Condensed. The detailed per-sync notes from the rebase era were dropped when the model changed to merge-based sync.

- **v0.41.1** (2026-10-30): first sync from the new host. v0.41.0 renamed upstream's module to `ganigeorgiev.com/pocketbase/pocketbase` (and moved `dbx`, `ozzo-validation/v4`, `tygoja`, `fexpr`), so all Go imports, the Dockerfile and `.goreleaser.yaml` ldflag were rewritten. Adopted: `Event.Extra`, `ServeEvent.StartBannerFunc`, thumbs `PB_THUMBS_MAX_SOURCE_PIXELS` default 100<<20, mailer fixes (upstream #7871), removal of the goja `nullObject` workaround. `plugins/update` now fetches from the new host.
- **v0.40.6** (2026-10-23): patch. Raised the minimum Go patch version to 1.27.3 (`release.yaml`).
- **v0.40.5** (2026-10-14): patch. The resolved Go became 1.27.2, so the lint pin moved to golangci-lint v2.14.0 (v2.13.2 was built with Go 1.27.0 and could not read export data).
- **v0.40.4** (2026-09-28): bumped `go-webauthn/webauthn` v0.18.0 to v0.18.2. Upstream's logger-deadlock fix (#7836) added `OnBootstrapClear`/`ClearBootstrap()`; the fork's OTLP sink-failure tally moved inside `runLogsWrite` in `core/base.go`, and the fork's `OnTerminate` flush was replaced by upstream's hook.
- **v0.40.1 and earlier**: WebAuthn layered on a rebased `feat/webauthn-passkey-support` branch, with `deploy/azure` rebuilt on top. The lint action moved to `golangci-lint-action@v9` because upstream renamed `gomodguard` to `gomodguard_v2`.
- **Branch model change** (#100): the two-branch rebase/rebuild flow was replaced by one trunk and merge-based sync. The module and binary were renamed to `github.com/doodlemania2/claviger` and `claviger` (the image keeps a compat symlink `/usr/local/bin/pocketbase`).

**M7 (several replicas on Postgres, `CLAVIGER_MULTI_REPLICA`).** Fork-only files: `tools/replica/` (the LISTEN/NOTIFY bus, the shared tables, advisory-lock helpers; `listen_pgx.go` is the only file that imports pgx and is excluded by `no_default_driver`), `core/multireplica.go`, `core/multireplica_pg_test.go`, `apis/multireplica_state.go`, `apis/realtime_replica.go`, `tests/pgtests/multireplica_test.go`. The mode is off unless the env var is set and refuses to start on SQLite; with it off every hook is inert. Nothing was added to `core.App`: the bus is read through `core.ReplicaBusOf(app)` (a type assertion on `*BaseApp`). Upstream-owned hunks:

| File | Fork change | Re-check on sync |
| --- | --- | --- |
| `tools/cron/cron.go` (+30), `tools/cron/job.go` (+15) | `Cron.SetRunGuard(RunGuard)`; `runDue` and `Job.Run` call the guard instead of the job when one is set. Jobs keep a `*Cron` back reference. With no guard the code path is the upstream one. | A rewritten `runDue`, `Add` or `Job.Run`. |
| `core/base.go` (+18) | `BaseAppConfig.DBURL` and `.MultiReplica`, `BaseApp.replicaBus`, `applyEnvMultiReplica` in `NewBaseApp`, `initReplicaBus()` in `Bootstrap` after `initLogger`, `registerMultiReplicaHooks()` next to `registerNotifyWatcherHooks()`. | `Bootstrap` order, new config fields. |
| `core/notify_watcher_test.go` (+13) | `skipNotifyWatcherOnDarwin(t)` at the top of `TestNotifyWatcher_SettingsUpdate` and `TestNotifyWatcher_CollectionsUpdate`, the helper at the end of the file, and the `runtime` import (#199: fsnotify duplicate events on macOS; the SQLite CI shards run on the m1 runner). | Re-add the two calls if upstream rewrites the tests; drop all three once #199 is fixed. |
| `core/migrations_runner.go` (+16) | `initMigrationsTable` runs inside a transaction holding the migrations advisory lock on Postgres (`CREATE TABLE IF NOT EXISTS` is not atomic). The SQLite statement is unchanged. | A rewritten `initMigrationsTable`. |
| `core/settings_query.go` (+10) | `ReloadSettings`: if the insert of the default settings loses a race with another replica (multi replica only), it loads the winner's row. | A rewritten `ReloadSettings`. |
| `apis/middlewares_rate_limit.go` (+14) | `rateLimiter.shared` and the first lines of `isAllowed`: the shared counter in Postgres, then fall back to the local one. `apis/rate_limit_fixed.go` (fork-owned) mirrors it in `Blocked`. | A rewritten `rateLimiter` or `isAllowed`. |
| `apis/realtime.go` (+1) | `bindRealtimeReplica(app)` after `bindRealtimeEvents(app)`. | |
| `apis/record_auth_with_oauth2_redirect.go` (+8) | When the client is not on this replica, forward the redirect over the bus. | A rewritten redirect handler. |
| `core/session.go`, `core/webhooks.go`, `core/webhooks_deliver.go`, `core/field_keys_ops.go`, `apis/record_auth_with_webauthn.go` (fork-owned) | Session cache publishes invalidations; webhook endpoint change event and `claimDue` (`FOR UPDATE SKIP LOCKED`); `lockFieldKeyOp(app)` takes a database lock and publishes a reload; WebAuthn ceremony sessions are shared. | |
| `entrypoint.sh` (fork-owned, prod-critical) | `multi_replica_on_postgres()` makes `acquire_single_writer` and `start_handover_watcher` return early. The SQLite path is untouched. Tests: `scripts/test_entrypoint_handover.sh` T11 and T12. | |
| `.forgejo/workflows/test.yml` | "Run the multi-replica suite" step in the `postgres` job. | |

After a sync: any new `app.Cron().Add` that cleans **replica local** state (the local `auxiliary.db`, in-memory maps) must be added to `localCronJobs` in `core/multireplica.go`, or it will run on one replica only. Any new in-process cache that another replica can invalidate needs an event (see `registerReplicaHandlers`). `grep -rn 'Store()\.\(Set\|GetOrSet\)' --include='*.go' core apis oidc | grep -v _test` lists the process-local state to review.
