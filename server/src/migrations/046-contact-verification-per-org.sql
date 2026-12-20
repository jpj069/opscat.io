-- A phone verification counts in the ORGANIZATION that did it, not for the
-- account everywhere (security review 2026-12-19).
--
-- The code is sent by one organization's provider, on that organization's plan,
-- and on the bring-your-own `webhook` provider the organization receives the
-- code itself — so it could "verify" a number its member does not hold, and the
-- number then rang (on another organization's Twilio, at its cost) wherever its
-- owner was on call. From here on a verification is a row per (method, org).
--
-- schema.sql already creates the table and the column for a fresh database and,
-- on an existing one, the table (CREATE TABLE IF NOT EXISTS of a table that is
-- not there yet); both statements below are therefore no-ops on every path but
-- the one that matters, and safe to run twice.
ALTER TABLE contact_methods ADD COLUMN IF NOT EXISTS verify_org_id UUID
  REFERENCES organizations(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS contact_method_verifications (
  method_id     BIGINT NOT NULL REFERENCES contact_methods(id) ON DELETE CASCADE,
  org_id        UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  verified_at   BIGINT NOT NULL,
  PRIMARY KEY (method_id, org_id)
);

-- Numbers verified BEFORE this change. Nothing on the row says which
-- organization sent the code, but the confirm route audited it:
-- `contact_method_verified`, detail = the kind, org_id = the organization the
-- person was acting in, written a few milliseconds after `verified_at`. Where
-- that record still exists (audit_log keeps 180 days) the attribution is exact.
-- Where it does not, the number is attributed to the person's HOME organization
-- — the one a session starts in, and so by far the likeliest place it was done.
--
-- Deliberately NOT done: (a) attributing it to every organization the person
-- belongs to, which is the bug itself, written into the data; (b) attributing it
-- to none, which would stop every phone from ringing at 03:00 on the morning
-- after a deploy, with nothing but a line in the notification log to say why.
-- A guess that is wrong for somebody shows on their own screen as "verify it
-- here" in the other organization, and in that organization's log as a skipped
-- delivery with the reason.
INSERT INTO contact_method_verifications (method_id, org_id, verified_at)
SELECT m.id, COALESCE(a.org_id, u.org_id), m.verified_at
  FROM contact_methods m
  JOIN users u ON u.id = m.user_id
  LEFT JOIN LATERAL (
    SELECT al.org_id
      FROM audit_log al
      JOIN organizations o ON o.id = al.org_id
     WHERE al.user_id = m.user_id
       AND al.action = 'contact_method_verified'
       AND al.detail = m.kind
       AND al.ts BETWEEN m.verified_at - 5000 AND m.verified_at + 60000
     ORDER BY abs(al.ts - m.verified_at)
     LIMIT 1
  ) a ON true
 WHERE m.kind IN ('sms', 'voice')
   AND m.verified_at IS NOT NULL
ON CONFLICT (method_id, org_id) DO NOTHING;

-- The account-wide timestamp means nothing for sms/voice any more. NULL rather
-- than left standing: a reader that still looks at it then fails CLOSED (the
-- number is treated as unverified) instead of resurrecting the cross-org rule.
UPDATE contact_methods SET verified_at = NULL
 WHERE kind IN ('sms', 'voice') AND verified_at IS NOT NULL;

-- A code pending at the moment of the deploy has no organization recorded, so
-- no organization may confirm it. Spend it, so the screen answers "no code was
-- sent, or it has expired" rather than blaming another organization; codes live
-- fifteen minutes, and a new one is a click away.
UPDATE contact_methods SET verify_hash = NULL, verify_expires_at = NULL
 WHERE verify_hash IS NOT NULL AND verify_org_id IS NULL;
