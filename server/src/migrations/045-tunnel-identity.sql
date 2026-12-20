-- The syslog tunnel attributes by inner address, so two things about that
-- address have to be decided by the database rather than by a route.
--
-- 1. A released address RESTS, however it was released.
--
-- The rest used to be a settings row (`tunnel_released_ips`) that only the
-- endpoint DELETE route wrote. Deleting an organisation cascades its endpoints
-- away without running that route, so their addresses went straight back into
-- the pool while the gateway still had the old peers configured. The table and
-- the trigger that fills it are in schema.sql — which runs before this file on
-- every boot — so here the table is only named for the reader, and the rests
-- the old settings row still holds are carried over: a deploy inside a rest
-- window must not end it.
--
-- The carry-over sits in its own exception block. The row is JSON the app
-- wrote, but this runs at boot on production, and an unreadable row must cost
-- the rests it held (exactly what the old reader did with one), never the boot.
CREATE TABLE IF NOT EXISTS tunnel_released_ips (
  ip            TEXT PRIMARY KEY,
  released_at   BIGINT NOT NULL
);
DO $$
BEGIN
  INSERT INTO tunnel_released_ips (ip, released_at)
    SELECT j.key, j.value::bigint
      FROM settings s, json_each_text(s.value::json) j
     WHERE s.key = 'tunnel_released_ips'
    ON CONFLICT (ip) DO NOTHING;
EXCEPTION WHEN others THEN
  RAISE NOTICE 'tunnel_released_ips: unreadable settings row, no rests carried over';
END $$;
DELETE FROM settings WHERE key = 'tunnel_released_ips';

-- 2. A WireGuard public key names ONE endpoint on the whole instance.
--
-- The gateway keys its interface by public key, so a second endpoint with the
-- same key replaced the first one's allowed address there. The route refused a
-- duplicate by reading first, which two requests in the same instant could both
-- pass; the unique index is what decides now.
--
-- Rows that already share a key would make the index fail, and failing here is
-- a boot loop on production. So they are resolved deterministically instead:
-- the endpoint that registered the key FIRST (lowest id) keeps it, and every
-- later one loses it. That is the safe direction — a duplicate was either a
-- copy-paste across two of the customer's own endpoints or somebody else's key
-- registered to take the tunnel over, and the earlier registration is the one
-- that was working before. An endpoint left without a key drops out of the
-- peer list; `PATCH /api/syslog/endpoints/:id {peerPublicKey}` gives it a new
-- one (the Settings page has no re-key control, so there it is delete and
-- re-create). Each one gets an audit row in its own organisation, so the change
-- is not silent.
WITH ranked AS (
  SELECT id, row_number() OVER (PARTITION BY peer_pubkey ORDER BY id) AS rn
    FROM syslog_endpoints WHERE peer_pubkey IS NOT NULL
), cleared AS (
  UPDATE syslog_endpoints e SET peer_pubkey = NULL
    FROM ranked r WHERE e.id = r.id AND r.rn > 1
  RETURNING e.org_id, e.name
)
INSERT INTO audit_log (org_id, ts, user_id, action, detail)
  SELECT org_id, (extract(epoch FROM clock_timestamp()) * 1000)::bigint, NULL,
         'syslog_endpoint_peer_key_cleared',
         name || ': its WireGuard key was also registered to an older endpoint — generate a new key pair for this one'
    FROM cleared;

CREATE UNIQUE INDEX IF NOT EXISTS idx_syslog_peer_pubkey
  ON syslog_endpoints (peer_pubkey) WHERE peer_pubkey IS NOT NULL;
