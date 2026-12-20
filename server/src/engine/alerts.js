'use strict';
// Alert engine: matches pipeline events against rules, honors cooldowns,
// sends via e-mail (see mailer.js), Microsoft Teams, Slack,
// Telegram, Discord, ntfy, Pushover or a generic webhook, records every
// attempt.
//
// The Microsoft channel is `msteams` everywhere in code and storage; "Teams"
// alone is ambiguous now that On-Call has a Team object of its own
// (docs/ONCALL-V1.md §2). The UI label is still "Microsoft Teams".
const { getOrgSetting } = require('../db');
const store = require('../db/shim');
const config = require('../config');
const { now, DEFAULT_ORG_ID } = require('../util');
const mailer = require('../mailer');
const alertMail = require('../lib/alert-mail');
const pipeline = require('./pipeline');
const { safeFetch } = require('../lib/ssrf');
const providerError = require('../lib/provider-error');
const orgMail = require('../lib/org-mail');
const sec = require('../security');

const getRules = store.prepare('SELECT * FROM alert_rules WHERE org_id = ? AND enabled = 1');
// The cooldown is CLAIMED in one statement — insert the fire, or move fired_at
// forward only if the previous one is already older than the cooldown — and
// `changes` is the decision. Read the row, compare in JS, then write, and two
// dispatchers of the same event both see the same fired_at, both pass, and the
// rule sends the page twice: two Slack messages, two Telegram messages, two
// POSTs to a customer's webhook. A page that is already out cannot be recalled,
// so this gate has to be the database's, not JS's.
const claimFire = store.prepare(`INSERT INTO rule_fires (rule_id, dedupe_key, fired_at) VALUES (?, ?, ?)
  ON CONFLICT(rule_id, dedupe_key) DO UPDATE SET fired_at = excluded.fired_at
  WHERE rule_fires.fired_at <= ?`);
const insNotif = store.prepare(`INSERT INTO notifications
  (org_id, ts, rule_id, rule_name, event_id, case_label, channel, ok, error)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`);
const caseForEvent = store.prepare("SELECT id FROM cases WHERE event_id = ? ORDER BY id DESC LIMIT 1");

function severityLabel(s) {
  return s >= 80 ? 'Critical' : s >= 60 ? 'High' : s >= 40 ? 'Medium' : s >= 20 ? 'Low' : 'Info';
}

// `mail` is a built message from lib/alert-mail — subject, html, text and
// headers together. It takes the whole object rather than a subject and a
// string of HTML so that a caller cannot render the body one way and the
// plaintext another; that split is exactly how the two e-mail call sites here
// drifted into two copies of the same `<pre>`.
//
// The sender line and the daily allowance are the organization's, and both come
// from lib/org-mail.js: in the cloud edition the address is always ours and a
// tenant may only cause so much mail in a day. A refusal THROWS, so it lands in
// the notification log as a failed delivery with the reason — never silently.
async function sendEmail(recipients, mail, orgId = DEFAULT_ORG_ID) {
  if (!mailer.mailConfigured()) throw new Error('no mail transport configured (SMTP_HOST)');
  const to = (Array.isArray(recipients) ? recipients : [recipients]).filter(Boolean);
  const budget = await orgMail.take(orgId, to.length);
  if (!budget.ok) {
    if (budget.first) {
      sec.audit(null, 'mail_allowance_reached', `${budget.used} of ${budget.limit} recipients today`, orgId);
    }
    throw new Error(`daily e-mail allowance reached (${budget.limit} recipients a day on this plan)`);
  }
  await mailer.sendMail({ from: orgMail.senderFor(orgId), to, subject: mail.subject,
    html: mail.html, text: mail.text, headers: mail.headers });
}

const orgAvatar = require('../lib/org-avatar');
const orgLabel = (orgId) => getOrgSetting(orgId, 'org_name', 'OpsCat');

// The org's identity for the mail header. `absolute: true` because a mail has
// no origin — the URL it carries is unused today (lib/alert-mail.js renders
// the initials and explains why the uploaded image is not in a mail), but a
// DTO that silently held a relative path would be a trap for whoever decides
// otherwise later.
//
// A failure here must not cost the alert: this is the badge on a message whose
// job is to page somebody, so an unreadable row degrades to no badge rather
// than throwing out of dispatch.
async function avatarFor(orgId) {
  try { return await orgAvatar.dtoFor(orgId, null, { absolute: true }); } catch { return null; }
}

// A deep link, or nothing. `?case=` and `?event=` are the overlay parameters
// the app already reads (web/src/pages/Cases.tsx, web/src/state.tsx), so the
// link opens the record rather than the list it is somewhere in — which is
// the question the mail raises and used not to answer.
//
// The id guard is not decoration: the rule TEST fires a synthetic event with
// `id: 0` (routes/ops.js), and `?event=0` is a link to a record that does not
// exist. A test mail gets the plain app link instead.
function deepLink(kind, id) {
  const n = Number(id);
  if (!Number.isInteger(n) || n <= 0) return null;
  return kind === 'case' ? `${config.baseUrl}/app/cases?case=${n}` : `${config.baseUrl}/app/monitor?event=${n}`;
}

// Every channel below posts to a URL a `lead` typed into a rule, so all of them
// go through safeFetch — scheme check, SSRF guard on every redirect hop,
// timeout, body cap (lib/ssrf.js). Without it a rule is a request forgery
// primitive pointed at the host's own network, exactly like the automation
// webhook action was. Telegram and Pushover are deliberately NOT here: their
// URLs are fixed API hosts and only the addressee comes from the rule.
const jsonPost = (url, obj) => safeFetch(url, {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(obj),
});

async function sendMsTeams(url, title, text) {
  // MessageCard works for Teams incoming webhooks and most generic receivers.
  const resp = await jsonPost(url, {
    '@type': 'MessageCard', '@context': 'https://schema.org/extensions',
    themeColor: 'f85149', summary: title, title, text,
  });
  if (!resp.ok) throw new Error(`webhook ${resp.status}`);
}

async function sendWebhook(url, payload) {
  const resp = await jsonPost(url, payload);
  if (!resp.ok) throw new Error(`webhook ${resp.status}`);
}

async function sendSlack(url, title, text) {
  const resp = await jsonPost(url, { text: `*${title}*\n${text}` });
  if (!resp.ok) throw new Error(`slack ${resp.status}`);
}

async function sendDiscord(url, title, text) {
  // Discord caps message content at 2000 chars.
  const resp = await jsonPost(url, { content: `**${title}**\n${text}`.slice(0, 2000) });
  if (!resp.ok) throw new Error(`discord ${resp.status}`);
}

async function sendNtfy(url, title, text, severity) {
  const resp = await safeFetch(url, {
    method: 'POST',
    headers: {
      // ntfy headers must stay ASCII; the title is built from event fields.
      Title: title.replace(/[^\x20-\x7e]/g, '?'),
      Priority: severity >= 80 ? 'urgent' : severity >= 60 ? 'high' : 'default',
      Tags: 'rotating_light',
    },
    body: text,
  });
  if (!resp.ok) throw new Error(`ntfy ${resp.status}`);
}

const TELEGRAM_PHRASES = {
  400: 'the provider rejected the request — check the chat id',
  401: 'the provider refused the bot token',
  403: 'the bot may not post to this chat',
  404: 'the provider refused the bot token',
};

async function sendTelegram(botToken, chatId, title, text) {
  const resp = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text: `${title}\n\n${text}` }),
  });
  // Telegram's `description` is prose ("Forbidden: bot was blocked by the
  // user"); its status already separates the cases that matter, so that is what
  // reaches the notification log (lib/provider-error.js).
  if (!resp.ok) throw new Error(providerError.describe('telegram', resp.status, null, { phrases: TELEGRAM_PHRASES }));
}

async function sendPushover(appToken, userKey, title, text, severity) {
  const resp = await fetch('https://api.pushover.net/1/messages.json', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      token: appToken, user: userKey, title, message: text.slice(0, 1024),
      priority: severity >= 80 ? '1' : '0',
    }),
  });
  if (!resp.ok) {
    // Pushover names the field it refused (`{"user":"invalid"}`), which is the
    // one thing a 400 does not say: the app token or the person's user key.
    let field = null;
    try {
      const b = JSON.parse(await resp.text());
      field = Object.keys(b).find((k) => b[k] === 'invalid' && /^[a-z_]{1,32}$/.test(k)) || null;
    } catch { /* the status is the reason */ }
    throw new Error(providerError.describe('pushover', resp.status, null,
      { code: field ? `${field}:invalid` : null, phrases: { 404: 'not found' } }));
  }
}

/**
 * Send ONE message to ONE address on ONE channel.
 *
 * The alert chain (engine/alert-chain.js) delivers to a person's contact
 * methods, which are the same eight channels a rule can name — so it calls
 * this rather than growing a second copy of the transports. One implementation
 * means the SSRF guard, the ntfy header sanitising and the Discord length cap
 * cannot be right in one place and missing in the other.
 *
 * The three LOUD channels are here too, and they are the only ones that need
 * more than an address:
 *
 *  - `sms` and `voice` go through the provider adapter (`lib/telephony.js`),
 *    which is what keeps a vendor out of this file. A call is handed the
 *    acknowledgement TOKEN rather than a message, because a call that cannot be
 *    answered with a keypress is a robocall.
 *  - `app` is the mobile app: a device token, delivered through Apple directly
 *    (hosted) or through the push relay (lib/app-push.js). Free, like `push`.
 *  - `push` carries a JSON subscription rather than an address, and reports its
 *    own cost as zero — it is the one loud channel that is free.
 *
 * The return value is `{ costMicros }` when the channel is metered, so the
 * caller can log what the night cost.
 */
async function sendVia(kind, address, { title, text, severity = 0, orgId = DEFAULT_ORG_ID,
  token = null, methodId = null, mail = null, alertId = null } = {}) {
  if (kind === 'sms') {
    const r = await require('../lib/telephony').sendSms(orgId, address, text);
    return { costMicros: r.costMicros ?? null };
  }
  if (kind === 'voice') {
    if (!token) throw new Error('a voice call needs an acknowledgement token');
    const r = await require('../lib/telephony').placeCall(orgId, address, { token, text });
    return { costMicros: r.costMicros ?? null };
  }
  if (kind === 'push') {
    let sub = null;
    try { sub = JSON.parse(address); } catch { /* handled below */ }
    const wp = require('../lib/webpush');
    if (!wp.isSubscription(sub)) throw new Error('push subscription is unreadable');
    await wp.send(sub, { title, body: text.split('\n')[0], url: `${config.baseUrl}/app/oncall/alerts` }, methodId);
    return { costMicros: 0 };
  }
  if (kind === 'app') {
    let device = null;
    try { device = JSON.parse(address); } catch { /* handled below */ }
    // A lock screen has two lines. The chain's `title` is a mail subject
    // ("[OpsCat ALERT] INC-2001 …") and the first line of `text` repeats its
    // tail, so a caller that HAS structure (`mail`, from the on-call chain) is
    // shown as what happened, then which record and how bad. The free-text
    // note never travels: it may quote a log line, and a relay would read it.
    const record = mail && Array.isArray(mail.facts) && mail.facts[0] ? String(mail.facts[0].value || '') : '';
    const head = mail && mail.headline ? mail.headline : title;
    const line = record ? `${record} · ${severityLabel(severity)} ${severity}` : text.split('\n')[0];
    // The alert's id travels so a tap opens THAT alert; a test send has none
    // and opens the list.
    await require('../lib/app-push').send(device, { title: head, body: line, alertId, orgId }, methodId);
    return { costMicros: 0 };
  }
  if (kind === 'email') {
    // `mail` lets a caller that HAS structure pass it (the on-call chain names
    // its facts and its acknowledgement link); a caller that only ever had a
    // message — the contact-method test — passes nothing and the message
    // renders as a block. Same shell either way, so there is one layout.
    await sendEmail([address], alertMail.build({
      subject: title, orgName: orgLabel(orgId), avatar: await avatarFor(orgId), headline: title,
      severity, sevLabel: severityLabel(severity), bodyText: text,
      footer: `${orgLabel(orgId)} · sent to a contact method on your on-call profile`,
      ...(mail || {}),
    }), orgId);
    return { costMicros: null };
  }
  if (kind === 'ntfy') { await sendNtfy(address, title, text, severity); return { costMicros: null }; }
  if (kind === 'telegram') {
    const botToken = getOrgSetting(orgId, 'telegram_bot_token');
    if (!botToken) throw new Error('telegram_bot_token not configured (Settings → Notifications)');
    await sendTelegram(botToken, address, title, text);
    return { costMicros: null };
  }
  if (kind === 'pushover') {
    const appToken = getOrgSetting(orgId, 'pushover_token');
    if (!appToken) throw new Error('pushover_token not configured (Settings → Notifications)');
    await sendPushover(appToken, address, title, text, severity);
    return { costMicros: null };
  }
  throw new Error(`channel "${kind}" is not available yet`);
}

/**
 * The rule alert as an e-mail — layout "Severity Rail" (lib/alert-mail.js).
 *
 * The SUBJECT is deliberately unchanged. It is what every mail rule, filter
 * and saved search a customer has built points at, and a layout change is no
 * reason to break them.
 *
 * Everything else is new, and each piece answers a question the old mail
 * raised without answering:
 *
 *  - WHEN, and for HOW LONG. `first_seen` was in the row and in no mail; with
 *    "Hits: 10" and no time, "is this ten seconds or ten hours" had no answer.
 *  - WHICH record. The link was `/app/monitor` — the list, never the case.
 *  - WHICH rule. With twenty rules, "make this stop" needs a name.
 */
async function buildRuleMail(rule, ev, orgId, caseRow, caseLabel, subject, sevLabel) {
  const at = Number(ev.last_seen) || now();
  const caseUrl = caseRow ? deepLink('case', caseRow.id) : null;
  const eventUrl = deepLink('event', ev.id);
  const facts = [
    { label: 'Device', value: ev.device, hint: ev.ip ? `(${ev.ip})` : '', mono: true },
    { label: 'Target', value: ev.target || '', mono: true },
    { label: 'First seen', value: alertMail.absTime(ev.first_seen), hint: relHint(ev.first_seen, at) },
    // Only when it differs: on the first hit the two instants are the same,
    // and a row repeating the one above it reads as a rendering fault.
    { label: 'Last seen',
      value: Number(ev.last_seen) !== Number(ev.first_seen) ? alertMail.absTime(ev.last_seen) : '',
      hint: relHint(ev.last_seen, now()) },
    { label: 'Hits', value: ev.hits == null ? '' : String(ev.hits) },
    { label: 'Case', value: caseLabel || '' },
  ];
  // The case is the primary destination when there is one: it is the object a
  // human acts ON, and the event is the evidence behind it.
  const primary = caseUrl ? { label: `Open case ${caseLabel}`, url: caseUrl }
    : eventUrl ? { label: 'Open event', url: eventUrl }
      : { label: 'Open OpsCat', url: `${config.baseUrl}/app/monitor` };
  const secondary = caseUrl && eventUrl ? { label: 'View event', url: eventUrl } : null;
  return alertMail.build({
    subject,
    orgName: orgLabel(orgId),
    avatar: await avatarFor(orgId),
    headline: ev.name,
    summary: ev.description || '',
    severity: ev.severity,
    sevLabel,
    facts,
    primary,
    secondary,
    at,
    footer: `Sent because rule "${rule.name}" matched. Recipients are configured on the rule.`,
    headers: {
      'X-OpsCat-Rule': rule.name,
      'X-OpsCat-Event': ev.name,
      ...(caseLabel ? { 'X-OpsCat-Case': caseLabel } : {}),
      // Ten mails about C-1010 become one thread instead of ten. Nothing
      // depends on it — a client that ignores References simply gets what it
      // gets today.
      ...(caseRow ? { References: `<opscat-case-${caseRow.id}@${mailHost()}>` } : {}),
    },
  });
}

// "(16m ago)" beside an absolute time. Parenthesised here rather than in the
// builder because the builder renders a hint verbatim and other callers may
// want a different one.
function relHint(ms, at) {
  const r = alertMail.relTime(ms, at);
  return r ? `(${r})` : '';
}

// The right-hand side of the synthetic message id used for threading. Derived
// from the configured base URL so a self-hoster's threads are their own.
function mailHost() {
  try { return new URL(config.baseUrl).hostname || 'opscat.io'; } catch { return 'opscat.io'; }
}

async function dispatch(rule, ev) {
  const orgId = rule.org_id || 1;
  const sevLabel = severityLabel(ev.severity);
  const caseRow = await caseForEvent.get(ev.id);
  const caseLabel = caseRow ? `C-${1000 + caseRow.id}` : null;
  const title = `[OpsCat ${sevLabel}] ${ev.name} on ${ev.device}`;
  const text = `${ev.description || ev.name}\n\nSeverity: ${ev.severity} (${sevLabel})\n` +
    `Device: ${ev.device}${ev.ip ? ` (${ev.ip})` : ''}\nHits: ${ev.hits}\n` +
    (caseLabel ? `Case: ${caseLabel}\n` : '') + `${config.baseUrl}/app/monitor`;
  let recipients = [];
  try { recipients = JSON.parse(rule.recipients || '[]'); } catch { /* noop */ }

  if (rule.channel === 'email') {
    if (!recipients.length) throw new Error('rule has no e-mail recipients');
    await sendEmail(recipients, await buildRuleMail(rule, ev, orgId, caseRow, caseLabel, title, sevLabel), orgId);
  } else if (rule.channel === 'msteams') {
    const url = recipients[0] || getOrgSetting(orgId, 'msteams_webhook_url');
    if (!url) throw new Error('no Microsoft Teams webhook URL configured');
    await sendMsTeams(url, title, text.replace(/\n/g, '<br>'));
  } else if (rule.channel === 'slack') {
    if (!recipients.length) throw new Error('rule has no Slack webhook URL');
    for (const url of recipients) await sendSlack(url, title, text);
  } else if (rule.channel === 'discord') {
    if (!recipients.length) throw new Error('rule has no Discord webhook URL');
    for (const url of recipients) await sendDiscord(url, title, text);
  } else if (rule.channel === 'ntfy') {
    if (!recipients.length) throw new Error('rule has no ntfy topic URL');
    for (const url of recipients) await sendNtfy(url, title, text, ev.severity);
  } else if (rule.channel === 'telegram') {
    const botToken = getOrgSetting(orgId, 'telegram_bot_token');
    if (!botToken) throw new Error('telegram_bot_token not configured (Settings → Notifications)');
    if (!recipients.length) throw new Error('rule has no Telegram chat id');
    for (const chatId of recipients) await sendTelegram(botToken, chatId, title, text);
  } else if (rule.channel === 'pushover') {
    const appToken = getOrgSetting(orgId, 'pushover_token');
    if (!appToken) throw new Error('pushover_token not configured (Settings → Notifications)');
    if (!recipients.length) throw new Error('rule has no Pushover user key');
    for (const userKey of recipients) await sendPushover(appToken, userKey, title, text, ev.severity);
  } else {
    const url = recipients[0];
    if (!url) throw new Error('rule has no webhook URL');
    await sendWebhook(url, {
      source: 'opscat', event: ev.name, device: ev.device, ip: ev.ip, target: ev.target,
      severity: ev.severity, severity_label: sevLabel, hits: ev.hits,
      description: ev.description, case: caseLabel, ts: ev.last_seen,
    });
  }
  return caseLabel;
}

const getActiveWindow = store.prepare(`SELECT name FROM maintenance_windows
  WHERE org_id = ? AND starts_at <= ? AND ends_at >= ? ORDER BY id LIMIT 1`);

// The chain's own signals. A rule that raised an alert ON one of these would
// build a perpetual motion machine: exhausted → event → alert → exhausted. The
// refusal is recorded rather than silent, because a rule that quietly never
// fires is indistinguishable from a quiet night.
const SELF_EVENTS = ['alert_exhausted', 'alert_undeliverable', 'oncall_gap'];

async function raiseFromRule(rule, ev, orgId) {
  const log = (err) => insNotif.run(orgId, now(), rule.id, rule.name, ev.id, null, 'alert', 0, err);
  if (SELF_EVENTS.includes(ev.name)) {
    await log(`refused: "${ev.name}" is raised BY the alert chain — a policy rule on it would escalate itself`);
    return;
  }
  // The OPEN case, not the latest one: an alert about a case somebody already
  // closed is the failure this whole slice is built to avoid.
  const c = await require('../lib/cases').openForEvent(orgId, ev.id);
  if (!c) {
    await log('no open case for this event — cases open at severity 60+, and an alert needs a subject');
    return;
  }
  const r = await require('./alert-chain').raise(orgId, {
    subjectKind: 'case', subjectId: c.id, policyId: rule.policy_id,
    source: `rule:${rule.id}`, severity: ev.severity,
  });
  if (r && r.error) await log(`alert not raised: ${r.error}`);
}

async function onEvent(ev) {
  const t = now();
  const orgId = ev.org_id || 1;
  const rules = await getRules.all(orgId);
  if (!rules.length) return;
  // planned work: keep recording events, but hold every notification back —
  // one visible "suppressed" line per rule/cooldown in the notification log
  const win = await getActiveWindow.get(orgId, t, t);
  for (const rule of rules) {
    if (ev.severity < rule.severity_min) continue;
    if (rule.trigger_name && rule.trigger_name !== ev.name) continue;
    // The claim happens BEFORE the send, unchanged: a dispatch that then fails
    // has burned the cooldown window, which is the same trade the maintenance
    // branch below already makes. The alternative — claim after a confirmed
    // send — would leave the gate open for the whole duration of the HTTP call,
    // which is precisely the window a second event arrives in.
    const claimed = await claimFire.run(rule.id, ev.dedupe_key, t, t - rule.cooldown_m * 60 * 1000);
    if (claimed.changes !== 1) continue; // somebody else is already sending this page
    if (win) {
      await insNotif.run(orgId, now(), rule.id, rule.name, ev.id, null, rule.channel, 1,
        `suppressed: maintenance window "${win.name}"`);
      continue;
    }
    // A rule with a policy target raises an ALERT instead of notifying a
    // channel: the ladder, the ack and the escalation, with no flow involved.
    // That is what makes on-call work in the community edition out of the box
    // (docs/ONCALL-V1.md §8) — one column on the rule, not a second engine.
    if (rule.target_type === 'policy') { await raiseFromRule(rule, ev, orgId); continue; }
    // Still NOT awaited against the caller: the loop must not serialise one
    // rule's HTTP call behind another's. The trailing catch is new only because
    // the notification-log write is a promise now — without it a failing log
    // write becomes an unhandledRejection instead of the console line it was.
    dispatch(rule, ev)
      .then((caseLabel) => insNotif.run(orgId, now(), rule.id, rule.name, ev.id, caseLabel, rule.channel, 1, null))
      .catch((err) => {
        const logged = insNotif.run(orgId, now(), rule.id, rule.name, ev.id, null, rule.channel, 0,
          String(err.message).slice(0, 300));
        console.error(`alert rule "${rule.name}" failed:`, err.message);
        return logged;
      })
      .catch((err) => console.error('alert notification log failed:', err && err.message));
  }
}

// `onEvent` is async now (Phase 4), and `pipeline.emit` is a synchronous
// fan-out whose `try/catch` therefore no longer sees a rejection — an unhandled
// one exits the process under NODE_ENV=test. The catch moves here, where it
// keeps exactly the old meaning: a failing alert listener is logged, never
// thrown at the ingest that caused it.
function start() {
  pipeline.on('event', (ev) => {
    onEvent(ev).catch((err) => console.error('alert engine failed:', err && err.message));
  });
}

module.exports = { start, dispatch, sendVia, sendEmail, severityLabel, SELF_EVENTS };
