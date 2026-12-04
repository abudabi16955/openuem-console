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
`internal/common/db.go`, which only logs an informational line, because a package deliberately set to "nobody" is stored the same way).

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

### Dependency re-pin after merging (ent AND nats → console → worker)

The console `go.mod` does not use upstream `open-uem` modules; it redirects both to
the fork with `replace` directives:

| Module | Current `replace` target | Why it must move |
| --- | --- | --- |
| `github.com/open-uem/ent` | `github.com/abudabi16955/ent v0.0.0-20261204100359-bcedd358d4e8` | ent PR #7 commit (`self_service_all`); not on `main` until merged |
| `github.com/open-uem/nats` | `github.com/abudabi16955/nats v0.0.0-20261203060936-d9b4250cbad0` | fork commit of the shared payloads; not on `open-uem/nats` `main` until its PR is merged |

After the PRs are merged these pseudo-versions no longer point at commits on the
upstream `main` branches, so **both pins are mandatory to update**, not only ent.
Order:

1. Merge ent PR #7 (`open-uem/ent`).
2. Merge the nats PR (`open-uem/nats`).
3. Console: re-pin ent to the `open-uem/ent` merge commit and nats to the
   `open-uem/nats` merge commit, and **remove both `replace ... => abudabi16955/...`
   lines**.
4. Worker: the same re-pin of both modules (its `go.mod` has its own `replace` lines).
5. Merge the console PR.
6. Merge the worker PR.

```sh
GOWORK=off go get github.com/open-uem/ent@<ent-main-sha> github.com/open-uem/nats@<nats-main-sha>
# then delete the two `replace github.com/open-uem/{ent,nats} => github.com/abudabi16955/...` lines
GOWORK=off go mod tidy
GOWORK=off go build ./... && GOWORK=off go vet ./... && GOWORK=off go test ./...
GOWORK=off go mod tidy -diff   # must exit 0
```
