-- Rollback of 20261204_self_service_all.up.sql (PostgreSQL). Idempotent.
--
-- Run it only AFTER the console and the worker have been rolled back to builds
-- that do not know the column. This loses the "offer to all agents" decisions
-- (self_service_all = true); the per-agent recipients table
-- self_service_package_recipients is not touched.
BEGIN;
ALTER TABLE self_service_packages
    DROP COLUMN IF EXISTS self_service_all;
COMMIT;
