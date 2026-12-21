'use strict';
/**
 * Approvals with a second factor.
 *
 * A pipeline asks: "may commit C of repository R go out?" — and names how many
 * of which people must say yes (x of y). Each person answers in the OpsCat
 * mobile app, and the answer is SIGNED on their phone with an Ed25519 key that
 * was created there, is stored behind Face ID / Touch ID, and never leaves the
 * device. The server holds only the public half (approval_signing_keys).
 *
 * What a signature binds to (the two strings below are the protocol; the app
 * builds them byte for byte — src/features/approvals/protocol.ts in
 * jpj069/opscat-mobile — and a change here is a change there):
 *
 *   digest  = sha256 hex of JSON.stringify(['opscat-approval/1', orgId, repo,
 *             ref, commit, title, required, createdAt])
 *   message = 'opscat-approval/1' \n origin \n requestId \n digest \n decision \n signedAt
 *
 * The app recomputes the digest from the fields it SHOWS and refuses to sign if
 * it differs from the server's — so a server (or anyone in between) cannot show
 * one commit and collect a signature for another. `origin` keeps a signature
 * for one OpsCat from being replayed at another; `signedAt` must be within
 * CLOCK_SKEW_MS of the server's clock, and one person answers a request once
 * (the primary key of approval_votes), so a captured answer cannot be replayed.
 *
 * The decision: approved once `required` people approved; DENIED as soon as one
 * eligible person denies. A veto, on purpose — for a deploy, one person who
 * knows why it must not go out is enough, and "outvoted" is not a state anybody
 * wants to explain after an outage. Expired after `expires_at`; canceled by the
 * pipeline that asked.
 */
const crypto = require('crypto');
const config = require('../config');

const VERSION = 'opscat-approval/1';
const CLOCK_SKEW_MS = 5 * 60 * 1000;
const DECISIONS = ['approve', 'deny'];

const isSha = (v) => typeof v === 'string' && /^[0-9a-f]{40}$|^[0-9a-f]{64}$/.test(v);
const b64uBytes = (v, n) => {
  if (typeof v !== 'string' || !/^[A-Za-z0-9_-]+$/.test(v)) return null;
  const buf = Buffer.from(v, 'base64url');
  return buf.length === n ? buf : null;
};

function digestOf({ orgId, repo, ref, commit, title, required, createdAt }) {
  const canonical = JSON.stringify([VERSION, String(orgId), repo, ref || '', commit, title, Number(required), Number(createdAt)]);
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function origin(url = config.baseUrl) {
  try { return new URL(url).origin; } catch { return String(url || ''); }
}

function messageFor({ requestId, digest, decision, signedAt, server = config.baseUrl }) {
  return [VERSION, origin(server), String(requestId), digest, decision, String(signedAt)].join('\n');
}

/** A public key the server will accept: exactly 32 bytes of Ed25519, base64url. */
const isPublicKey = (v) => !!b64uBytes(v, 32);

/** True only for a valid Ed25519 signature by `publicKey` over `message`. Never throws. */
function verify(publicKey, message, signature) {
  const raw = b64uBytes(publicKey, 32);
  const sig = b64uBytes(signature, 64);
  if (!raw || !sig) return false;
  try {
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') }, format: 'jwk' });
    return crypto.verify(null, Buffer.from(message, 'utf8'), key, sig);
  } catch {
    return false;
  }
}

/**
 * The state a request is in given its votes. Pure: the route writes what this
 * says, inside the same statement that records the vote's consequence.
 */
function decide({ required, approvers, votes }) {
  const eligible = new Set(approvers);
  const counted = votes.filter((v) => eligible.has(String(v.user_id)));
  if (counted.some((v) => v.decision === 'deny')) return 'denied';
  if (counted.filter((v) => v.decision === 'approve').length >= required) return 'approved';
  return 'pending';
}

module.exports = { VERSION, CLOCK_SKEW_MS, DECISIONS, isSha, isPublicKey, digestOf, origin, messageFor, verify, decide };
