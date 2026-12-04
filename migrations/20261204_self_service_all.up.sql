-- Software Catalog: per-package self-service audience flag (PostgreSQL).
-- Idempotent: safe to run more than once, and safe on a database where the
-- console already created the column through ent auto-migration (ENV != prod).
--
-- Fail-closed: every existing row gets false, i.e. "no audience" = visible to
-- nobody. Existing packages are NOT switched to "all"; an administrator
-- chooses the audience in Software > Packages.
BEGIN;
ALTER TABLE self_service_packages
    ADD COLUMN IF NOT EXISTS self_service_all boolean NOT NULL DEFAULT false;
COMMIT;
