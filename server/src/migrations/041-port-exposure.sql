-- Outside-in port check (engine/exposure.js): which of a host's listening TCP
-- ports answer from the internet. Two new tables (same DDL as schema.sql) and
-- two columns on existing ones.
ALTER TABLE agent_inventory ADD COLUMN IF NOT EXISTS exposure_checked_at BIGINT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS exposure_allowed_ports TEXT;

CREATE TABLE IF NOT EXISTS agent_addresses (
  agent_id      BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  family        BIGINT NOT NULL CHECK (family IN (4, 6)),
  ip            TEXT NOT NULL,
  seen_at       BIGINT NOT NULL,
  PRIMARY KEY (agent_id, family)
);

CREATE TABLE IF NOT EXISTS agent_port_exposure (
  agent_id      BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  port          BIGINT NOT NULL,
  open          BIGINT NOT NULL,           -- 1 = a TCP connect from the OpsCat server succeeded
  open_on       TEXT,                      -- JSON [ip] the port answered on
  process       TEXT,
  checked_at    BIGINT NOT NULL,
  first_open_at BIGINT,
  PRIMARY KEY (agent_id, port)
);
