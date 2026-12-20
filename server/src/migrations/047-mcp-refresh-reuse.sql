-- MCP OAuth: refresh-token reuse detection, and a sweep for registered clients
-- (lib/oauth.js § rotateRefresh, § sweepClients).
--
-- Until here a rotated refresh token was DELETED, so presenting it again
-- answered "unknown token" and nothing else happened: whoever held the other
-- copy kept a live branch of the grant, and nobody was told. RFC 9700 §4.14.2
-- answers reuse by revoking the whole grant, which needs two things the table
-- did not have — a name for the grant (`grant_id`), and a memory of the tokens
-- already rotated (`rotated_at`, kept until the token's own expiry).
--
-- Existing tokens get the grant they always had in effect: revocation keyed on
-- (client, user, org), so that triple is the family. Nothing is re-issued.
ALTER TABLE oauth_tokens ADD COLUMN IF NOT EXISTS grant_id    TEXT;
ALTER TABLE oauth_tokens ADD COLUMN IF NOT EXISTS parent_hash TEXT;
ALTER TABLE oauth_tokens ADD COLUMN IF NOT EXISTS rotated_at  BIGINT;
ALTER TABLE oauth_tokens ADD COLUMN IF NOT EXISTS revoked_at  BIGINT;
UPDATE oauth_tokens
  SET grant_id = 'legacy-' || md5(client_id || ':' || user_id::text || ':' || org_id::text)
  WHERE grant_id IS NULL;
ALTER TABLE oauth_tokens ALTER COLUMN grant_id SET NOT NULL;

-- Open registration only ever grew the client table. The sweep needs to know
-- whether a client completed an authorization and when it last had a token
-- issued; for existing clients the tokens table still holds that (expired rows
-- were never purged before this change), so it is backfilled from there. A
-- client with no token row at all is treated as never authorized.
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS authorized_at  BIGINT;
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS last_active_at BIGINT;
UPDATE oauth_clients c
  SET authorized_at = t.first_at, last_active_at = t.last_at
  FROM (SELECT client_id, MIN(created_at) AS first_at,
               MAX(GREATEST(created_at, COALESCE(last_used_at, 0))) AS last_at
        FROM oauth_tokens GROUP BY client_id) t
  WHERE t.client_id = c.client_id AND c.authorized_at IS NULL;
