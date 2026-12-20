'use strict';
/* What one organization may do with OUR mail transport.
 *
 * An alert rule mails up to twenty addresses nobody has confirmed, about an
 * event whose name and description came out of a log line the tenant wrote. In
 * the cloud edition that mail leaves through the platform's sender, with the
 * platform's reputation behind it. Two things were open:
 *
 *  - THE SENDER. `alert_email_from` was a free string of up to 10 000
 *    characters per organization, handed to the transport as-is. So the address
 *    was the tenant's choice, and so was the display name.
 *  - THE VOLUME. Rules are unlimited and cooldowns are the tenant's own
 *    setting, so nothing bounded how much one organization could send.
 *
 * On a self-hosted instance both are the operator's own business — it is their
 * SMTP server and their domain — so the community edition keeps the free
 * choice and has no allowance. It still refuses a control character, because
 * that is a header whoever owns the server.
 */
const q = require('../db/shim');
const { getSetting, getOrgSetting } = require('../db');
const plans = require('../plans');
const { DEFAULT_ORG_ID } = require('../util');
const { dayBudget } = require('./day-budget');

const PLATFORM_DEFAULT = 'OpsCat Alerts <alerts@opscat.io>';
const MAX_FROM = 200;
const MAX_NAME = 60;

// `Name <addr>` or a bare `addr`. Deliberately small: this is a sender line we
// build ourselves, not an RFC 5322 parser.
function splitFrom(value) {
  const s = String(value || '').trim();
  const m = /^(.*)<([^<>\s]+)>$/.exec(s);
  if (m) return { name: m[1].trim().replace(/^"(.*)"$/, '$1').trim(), address: m[2] };
  return { name: '', address: s };
}
const ADDRESS_RE = /^[^\s@<>"(),;:\\]+@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;

/** Why `value` cannot be a sender line, or null. For the settings route. */
function fromError(value) {
  if (typeof value !== 'string') return 'sender must be text';
  if (value === '') return null; // cleared: back to the default
  if (value.length > MAX_FROM) return `sender is too long (max ${MAX_FROM} characters)`;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\u2028\u2029]/.test(value)) return 'sender must be a single line';
  const { address } = splitFrom(value);
  if (!ADDRESS_RE.test(address)) return 'sender must be an address, or Name <address>';
  return null;
}

// A display name that cannot close its own quotes or open an address.
function cleanName(name) {
  // eslint-disable-next-line no-control-regex
  return String(name || '').replace(/[\u0000-\u001f\u007f\u2028\u2029<>"\\]/g, '').replace(/\s+/g, ' ')
    .trim().slice(0, MAX_NAME);
}

/**
 * The From line for mail an organization causes.
 *
 * Cloud: the ADDRESS is always the platform's. The organization chooses the
 * display name only, and a name that does not say where the mail comes from
 * has it added — "Acme NOC via OpsCat" — because the display name is all most
 * clients show and the address behind it is ours.
 */
function senderFor(orgId = DEFAULT_ORG_ID) {
  const platform = getSetting('alert_email_from', PLATFORM_DEFAULT) || PLATFORM_DEFAULT;
  const own = getOrgSetting(orgId, 'alert_email_from', '') || '';
  if (!require('../edition').isCloud()) {
    return own && !fromError(own) ? own : platform;
  }
  const base = splitFrom(platform);
  const address = ADDRESS_RE.test(base.address) ? base.address : splitFrom(PLATFORM_DEFAULT).address;
  if (!own || String(orgId) === String(DEFAULT_ORG_ID)) return `${cleanName(base.name) || 'OpsCat'} <${address}>`;
  let name = cleanName(splitFrom(own).name) || cleanName(base.name) || 'OpsCat';
  if (!/opscat/i.test(name)) name = `${name} via OpsCat`;
  return `${name} <${address}>`;
}

// ---- the daily allowance ----------------------------------------------------
// Counted in RECIPIENTS, since that is what a receiving server counts
// Counted in memory, written behind to `day_budgets` (lib/day-budget.js).
const budget = dayBudget('mail');
const orgPlan = q.prepare('SELECT plan FROM organizations WHERE id = ?');

async function allowanceFor(orgId) {
  if (!require('../edition').isCloud()) return -1;
  const org = await orgPlan.get(orgId);
  return plans.limitFor(org ? org.plan : 'free', 'mailsPerDay');
}

/**
 * Take `n` recipients out of today's allowance. `{ ok, limit, used }` — `ok`
 * false means NOTHING was taken and the mail must not be sent. `first` is true
 * exactly once per organization per day, for the audit line.
 */
async function take(orgId, n = 1, at = Date.now()) {
  return budget.take(orgId, n, await allowanceFor(orgId), at);
}

const _reset = () => budget.reset();

module.exports = { senderFor, fromError, take, allowanceFor, splitFrom, cleanName, _reset };
