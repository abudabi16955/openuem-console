# Manual database migrations

`models.New` only runs ent auto-migration when `ENV != prod`
(`internal/models/model.go`). A production database (`ENV=prod`) is never
migrated by the console, so the files here must be applied by hand.

## 20261204 — `self_service_packages.self_service_all`

| File | Purpose |
| --- | --- |
| `20261204_self_service_all.up.sql` | `ADD COLUMN IF NOT EXISTS self_service_all boolean NOT NULL DEFAULT false` |
| `20261204_self_service_all.down.sql` | `DROP COLUMN IF EXISTS self_service_all` (rollback) |

Both are idempotent and wrapped in a transaction.

```sh
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/20261204_self_service_all.up.sql
psql "$DATABASE_URL" -c "\d self_service_packages" | grep self_service_all   # verify
```

Existing rows get `false`: **nobody sees an old package** until an administrator
picks an audience. There is no backfill (see `reportPackagesWithoutAudience` in
`internal/common/db.go`, which only logs a warning).

### Who depends on the column

| Repository | Where | Why |
| --- | --- | --- |
| `ent` (PR #7, branch `feat/self-service-all`) | `schema/selfservicepackage.go`, `migrate/schema.go` | Defines the field; every generated query on `self_service_packages` selects it |
| `openuem-console` | `internal/models/selfservice_package_audience.go` | Audience rules, portal filter |
| `openuem-worker` | via the ent pin in `go.mod` | Any worker role that reads `self_service_packages` selects the column, so it fails with `column "self_service_all" does not exist` on an unmigrated database |

### Rollout order: DB → console → worker

1. **Database** — run the up script (before any binary that uses the new ent).
2. **Console** — deploy the build pinned to the new ent.
3. **Worker** — deploy the worker pinned to the new ent.

Rolling back is the reverse: worker → console → run the down script last.

### Ent pin order after merging (ent → console → worker)

The console `go.mod` currently pins ent to the PR #7 commit
(`github.com/open-uem/ent` replaced by `abudabi16955/ent`, `bcedd358d4e8`).
After ent PR #7 is merged, that pseudo-version no longer points at a commit on
`main`. **Re-pin the console to the merge commit of ent `main`** before the
console PR is merged (and the same for the worker): merge ent first, then
re-pin and merge the console, then re-pin and merge the worker.
```sh
GOWORK=off go get github.com/open-uem/ent@<ent-main-sha> && GOWORK=off go mod tidy
GOWORK=off go build ./... && GOWORK=off go vet ./...
```
