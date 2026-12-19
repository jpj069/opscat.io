-- The OpsCat mobile app as a contact method (kind `app`, lib/app-push.js).
-- The kind list is a CHECK on the table, and an existing database keeps the old
-- one: `CREATE TABLE IF NOT EXISTS` in schema.sql is a no-op there. The
-- constraint has the name Postgres gives an inline column CHECK.
ALTER TABLE contact_methods DROP CONSTRAINT IF EXISTS contact_methods_kind_check;
ALTER TABLE contact_methods ADD CONSTRAINT contact_methods_kind_check
  CHECK (kind IN ('email','sms','voice','push','pushover','ntfy','telegram','app'));
