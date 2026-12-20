'use strict';
// Public heartbeat ping endpoint — authenticated solely by the unguessable
// token in the URL (like healthchecks.io), so a one-line curl works from any
// cron job. GET and POST both count as a ping.
const express = require('express');
const q = require('./../db/shim');
const { now, sha256, httpError } = require('../util');
const { orgUsableSql } = require('../lib/org-state');

const router = express.Router();

// The JOIN is the organization check (security.js `orgUsableSql`): a heartbeat
// of a suspended organization answers exactly like an unknown one.
const findByToken = q.prepare(`SELECT h.id FROM heartbeats h JOIN organizations o ON o.id = h.org_id
  WHERE h.token_hash = ? AND h.enabled = 1 AND ${orgUsableSql('o')}`);
const ping = q.prepare('UPDATE heartbeats SET last_ping_at = ?, alerted_at = NULL WHERE id = ?');

router.all('/heartbeat/:token', async (req, res) => {
  if (req.method !== 'GET' && req.method !== 'POST' && req.method !== 'HEAD') {
    return httpError(res, 405, 'use GET or POST');
  }
  const row = await findByToken.get(sha256(String(req.params.token || '')));
  if (!row) return httpError(res, 404, 'unknown heartbeat');
  await ping.run(now(), row.id);
  res.json({ ok: true });
});

module.exports = router;
