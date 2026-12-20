-- An invitation to join an organization, for an address that ALREADY has an
-- account (lib/invites.js § sendJoinLink). It is a login token like the other
-- two purposes — single use, hashed, expiring — and it carries what accepting
-- it does: which organization, in which role.
--
-- Until this existed an organization's admin attached any existing account by
-- typing its address, and the account's owner was not asked.
ALTER TABLE login_tokens ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE login_tokens ADD COLUMN IF NOT EXISTS role TEXT;
