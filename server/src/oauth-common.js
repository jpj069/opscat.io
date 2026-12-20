'use strict';
/*
 * Shared plumbing for social logins. Community providers (GitHub) and the
 * EE providers (Google, Microsoft) both go through here: CSRF state rows in
 * `oauth_states`, then a common "e-mail → user" finish step.
 *
 * Sign-up for a previously unknown e-mail requires the EE accounts module
 * (cloud edition). In a community build that module is absent and unknown
 * e-mails are turned away — social login then only works for users that an
 * admin has already created.
 */
const crypto = require('crypto');
const q = require('./db/shim');
const config = require('./config');
const edition = require('./edition');
const { now } = require('./util');
const sec = require('./security');

let eeAccounts = null;
try { eeAccounts = require('./ee/accounts'); } catch (e) { /* community build */ }

const insState = q.prepare('INSERT INTO oauth_states (state, provider, redirect, created_at) VALUES (?, ?, ?, ?)');
const getState = q.prepare('SELECT * FROM oauth_states WHERE state = ?');
const delState = q.prepare('DELETE FROM oauth_states WHERE state = ?');

const STATE_TTL_MS = 10 * 60 * 1000;

/* The state is bound to the BROWSER that started the flow.
 *
 * A state row alone proves that somebody started a sign-in here — not that it
 * was this browser. So a stranger could start one, stop before the callback,
 * and hand the finished callback URL (their code, their state) to a victim:
 * the victim's browser completes it and is now signed in to the STRANGER's
 * account, where everything they add — API keys, agents, alert recipients —
 * lands in an organization somebody else reads.
 *
 * The cookie closes that. It is set on the response that redirects to the
 * provider, and the callback only accepts a state the same browser brings back
 * in it. `SameSite=Lax` is required, not incidental: the callback is a
 * top-level navigation arriving from the provider's site, which `Strict` would
 * strip the cookie from.
 */
const STATE_COOKIE = 'opscat_oauth';

async function beginState(provider, redirectQuery, res) {
  const state = crypto.randomBytes(16).toString('hex');
  const redirect = typeof redirectQuery === 'string' ? redirectQuery.slice(0, 200) : '/app';
  await insState.run(state, provider, redirect, now());
  const attrs = [`${STATE_COOKIE}=${state}`, 'Path=/api/auth', 'HttpOnly', 'SameSite=Lax',
    `Max-Age=${Math.floor(STATE_TTL_MS / 1000)}`];
  if (config.cookieSecure) attrs.push('Secure');
  res.append('Set-Cookie', attrs.join('; '));
  return state;
}

function sameString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || !a.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

async function consumeState(state, provider, req) {
  const row = state ? await getState.get(state) : null;
  if (!row || row.provider !== provider || now() - row.created_at > STATE_TTL_MS) return null;
  // Not this browser's flow. The row is left alone: it is still the state of
  // whoever really started it.
  if (!sameString(sec.parseCookies(req)[STATE_COOKIE], String(state))) return null;
  await delState.run(state);
  return row;
}

// Finish an OAuth flow with a provider-verified identity. `emailVerified` must
// only be true when the provider actually vouches for the address.
async function finishLogin(req, res, row, { provider, email, name, emailVerified }) {
  if (!email || !emailVerified) return res.redirect('/app/login?error=email');
  email = String(email).toLowerCase();

  let user = await q.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (user) {
    if (!user.active) return res.redirect('/app/login?error=disabled');
    // adopt the provider for password-less accounts created via invite
    await q.prepare("UPDATE users SET auth_provider = ? WHERE id = ? AND auth_provider = 'password' AND pass_hash = ''")
      .run(provider, user.id);
    // a pending forced change means the password is an admin-issued temporary
    // one the user may never have seen; the provider just vouched for the
    // address, so retire that password instead of forcing a change
    if (user.must_change_password) {
      await q.prepare(`UPDATE users SET auth_provider = ?, pass_salt = '', pass_hash = '',
        must_change_password = 0 WHERE id = ?`).run(provider, user.id);
      sec.audit(user.id, 'temp_password_retired', provider, user.org_id);
    }
    // A signup nobody has approved yet gets no session — not through the
    // provider either. Checked AFTER the adoption above on purpose: the provider
    // has just vouched for the address, which is worth recording for an account
    // whose address was unproven until now.
    if (await sec.awaitingApproval(user.id)) return res.redirect('/app/login?error=pending');
  } else {
    // unknown e-mail → self-service signup (cloud edition + EE module only)
    if (!edition.isCloud() || !config.signupsOpen || !eeAccounts) {
      return res.redirect('/app/login?error=nosignup');
    }
    const fallbackName = name || email.split('@')[0];
    if (await eeAccounts.signupQueueFull()) return res.redirect('/app/login?error=nosignup');
    const created = await eeAccounts.createOrganizationWithOwner({
      orgName: `${fallbackName}'s team`, email, name: fallbackName, provider,
      status: eeAccounts.signupStatus(),
    });
    user = created.user;
    const ip = sec.clientIp(req);
    sec.audit(user.id, `signup_${provider}`, `${email} from ${ip}`, created.org.id);
    // The provider verified the address, and that is ALL it verified. Whether
    // this person gets an organization here is the operator's call: no session
    // until then (see ee/accounts.js § signup approval).
    if (created.org.status === 'pending') {
      eeAccounts.notifyOperatorsOfSignup({ org: created.org, user, provider, ip });
      return res.redirect('/app/login?notice=pending');
    }
  }

  const { sid } = await sec.createSession(user.id, req);
  sec.setSessionCookie(res, sid);
  sec.audit(user.id, `login_${provider}`, sec.clientIp(req), user.org_id);
  // A LOCAL path only. `startsWith('/')` alone also accepts `//evil.example` and
  // `/\\evil.example`, which a browser reads as another host — a sign-in link to
  // our own domain that lands the freshly signed-in user on somebody else's.
  const next = typeof row.redirect === 'string' && /^\/(?![/\\])/.test(row.redirect) ? row.redirect : '/app';
  res.redirect(next);
}

module.exports = { beginState, consumeState, finishLogin };
