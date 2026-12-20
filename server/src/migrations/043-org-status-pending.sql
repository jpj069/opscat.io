-- Self-service signups wait for a platform super-admin (ee/accounts.js,
-- routes/superadmin.js § approve/reject). The status list is a CHECK on the
-- table, and an existing database keeps the old one: `CREATE TABLE IF NOT
-- EXISTS` in schema.sql is a no-op there. The constraint has the name Postgres
-- gives an inline column CHECK.
--
-- No existing row changes: every organization that is `active` today stays
-- active. Whether an organization that signed up BEFORE this gate should be
-- reviewed is the operator's decision, made per organization in the console.
ALTER TABLE organizations DROP CONSTRAINT IF EXISTS organizations_status_check;
ALTER TABLE organizations ADD CONSTRAINT organizations_status_check
  CHECK (status IN ('active','suspended','pending'));
