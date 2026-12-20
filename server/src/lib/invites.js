'use strict';
// Account activation by LINK, not by a password an admin relays through a chat.
//
// The old flow created the user with a random password, showed it to the admin
// once, and forced a change at first login. Three things were wrong with it: the
// secret travelled through Slack/WhatsApp, the new colleague had to type a
// 16-character base64url string on a phone and then immediately invent another
// password, and none of it was necessary — the product already had magic-link
// sign-in, with the token table, the TTL and the mail transport all in place.
//
// So an invitation is a single-use token with a 7-day TTL and purpose 'invite'.
// Opening it signs the user in; setting a password is then an OFFER, because the
// account works passwordless and the same mail can always let them back in.
//
// The one-time password survives as the FALLBACK for instances with no mail
// transport (community, air-gapped). There the shared secret is unavoidable, so
// `must_change_password` stays set and the forced dialog stays hard — the point
// was never to remove that guard, it was to stop creating the secret it guards.
const crypto = require('crypto');
const q = require('../db/shim');
const { getSetting } = require('../db');
const config = require('../config');
const { now, sha256, escapeHtml } = require('../util');
const mailer = require('../mailer');
const { headerSafe } = require('./alert-mail');

const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

// A re-invite supersedes the first link, and expired rows of every purpose are
// swept while we are here.
const delPending = q.prepare(`DELETE FROM login_tokens
  WHERE (user_id = ? AND purpose = 'invite') OR expires_at < ?`);
const insInvite = q.prepare(`INSERT INTO login_tokens (token_hash, user_id, created_at, expires_at, purpose)
  VALUES (?, ?, ?, ?, 'invite')`);
const clearPass = q.prepare(`UPDATE users SET pass_salt = '', pass_hash = '', must_change_password = 0
  WHERE id = ?`);

const mailConfigured = () => mailer.mailConfigured();

/**
 * Issue an activation link for `user` and mail it. Throws if the send fails, so
 * the caller can fall back to a one-time password rather than leaving someone
 * with an account they cannot reach.
 *
 * kind: 'invite'   — a new colleague;
 *       'reset'    — an admin cleared their password;
 *       'approved' — a self-service signup a platform operator just approved;
 *       'signup'   — a self-service signup on an instance without the approval
 *                    gate: the link is what proves the address is theirs.
 *
 * `orgName` and `invitedBy` are TENANT-CHOSEN free text, and this mail goes to an
 * address the same tenant chose. Unescaped — as they were — an organization
 * called `<a href="https://evil.example">Reset your password</a>` made this a
 * phishing mail with our sender address on it, sent to anyone the tenant cared
 * to "invite". Both are escaped in the body and made header-safe in the subject.
 */
async function sendInviteLink(user, { kind = 'invite', orgName = '', invitedBy = '' } = {}) {
  const token = crypto.randomBytes(32).toString('base64url');
  const t = now();
  await delPending.run(user.id, t);
  await insInvite.run(sha256(token), user.id, t, t + INVITE_TTL_MS);

  const url = `${config.baseUrl}/app/login?token=${token}`;
  const from = getSetting('auth_email_from', getSetting('alert_email_from', 'OpsCat <alerts@opscat.io>'));
  // "to Acme on OpsCat", but just "to OpsCat" when the org IS called OpsCat —
  // otherwise our own instance mails "invited to OpsCat on OpsCat".
  const where = orgName && orgName !== 'OpsCat' ? `${orgName} on OpsCat` : 'OpsCat';
  const by = invitedBy ? ` by ${invitedBy}` : '';
  const copy = {
    invite: {
      subject: `You have been invited to ${where}`,
      intro: `You have been invited to ${where}${by}. Click to activate your account:`,
      cta: 'Activate your account',
    },
    reset: {
      subject: 'Set a new OpsCat password',
      intro: `Your OpsCat password was reset${by}. Click to set a new one:`,
      cta: 'Set a new password',
    },
    approved: {
      subject: 'Your OpsCat account is approved',
      intro: 'Your OpsCat account has been approved. Click to activate it:',
      cta: 'Activate your account',
    },
    signup: {
      subject: 'Activate your OpsCat account',
      intro: 'Welcome to OpsCat. Click to activate your account:',
      cta: 'Activate your account',
    },
  }[kind] || null;
  if (!copy) throw new Error(`unknown invite kind: ${kind}`);
  const note = 'This link works once and expires in 7 days. If you did not expect it, ignore this mail.';

  await mailer.sendMail({
    from,
    to: [user.email],
    subject: headerSafe(copy.subject, 200),
    html: mailer.linkMail({ intro: escapeHtml(copy.intro), cta: copy.cta, url, note }),
    text: `${copy.intro}\n${url}\n\n${note}\n`,
  });
}

/* ---- joining an organization with an account that already exists ----------
 *
 * `users` is one row per address across every organization, so "add a member"
 * for a known address used to attach that account on the spot: its owner was not
 * asked, was shown in the inviting organization's user list with name and
 * last-seen time, could be put into its on-call rotation and paged — and found a
 * stranger's organization in their switcher. The membership is now created by
 * the person it is about, from a link only their mailbox receives.
 *
 * A separate purpose from 'invite' on purpose: that one activates an account
 * nobody has used yet; this one changes what an existing, working account can
 * reach. The cleanup rules differ too — a re-invite supersedes the earlier link
 * for the SAME organization and leaves every other organization's alone.
 */
const delJoin = q.prepare(`DELETE FROM login_tokens
  WHERE user_id = ? AND purpose = 'join' AND org_id = ? AND used_at IS NULL`);
const insJoin = q.prepare(`INSERT INTO login_tokens
  (token_hash, user_id, created_at, expires_at, purpose, org_id, role) VALUES (?, ?, ?, ?, 'join', ?, ?)`);

/**
 * Mail `user` a link that, once opened, makes them a member of `orgId` as `role`.
 * Throws when the send fails, and leaves no token behind in that case: a link
 * nobody received must not stay redeemable for a week.
 * @param {{id: string, email: string}} user
 * @param {{orgId: string, role: string, orgName?: string, invitedBy?: string}} opts
 */
async function sendJoinLink(user, { orgId, role, orgName = '', invitedBy = '' }) {
  const token = crypto.randomBytes(32).toString('base64url');
  const hash = sha256(token);
  const t = now();
  await delJoin.run(user.id, orgId);
  await insJoin.run(hash, user.id, t, t + INVITE_TTL_MS, orgId, role);

  const url = `${config.baseUrl}/app/login?token=${token}`;
  const from = getSetting('auth_email_from', getSetting('alert_email_from', 'OpsCat <alerts@opscat.io>'));
  const where = orgName && orgName !== 'OpsCat' ? `${orgName} on OpsCat` : 'OpsCat';
  const by = invitedBy ? ` by ${invitedBy}` : '';
  const intro = `You have been invited${by} to join ${where} as ${role}. Click to accept:`;
  const note = 'This link works once and expires in 7 days. Nothing changes unless you open it — '
    + 'if you did not expect this invitation, ignore this mail.';
  try {
    await mailer.sendMail({
      from,
      to: [user.email],
      subject: headerSafe(`You have been invited to join ${where}`, 200),
      html: mailer.linkMail({ intro: escapeHtml(intro), cta: 'Join organization', url, note }),
      text: `${intro}\n${url}\n\n${note}\n`,
    });
  } catch (e) {
    await q.prepare('DELETE FROM login_tokens WHERE token_hash = ?').run(hash);
    throw e;
  }
}

/** Take an unanswered join invitation back. Resolves to the number withdrawn. */
async function revokeJoin(userId, orgId) {
  return (await delJoin.run(userId, orgId)).changes;
}

/** Clear a user's password entirely — the account becomes link-only until they set one. */
function clearPassword(userId) {
  return clearPass.run(userId);
}

module.exports = { sendInviteLink, sendJoinLink, revokeJoin, clearPassword, mailConfigured, INVITE_TTL_MS };
