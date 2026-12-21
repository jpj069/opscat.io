'use strict';
/* The starter alert rules: an organization nobody configured still mails its
 * owner when something breaks (lib/starter-rules.js).
 *
 * The defect they fix is an absence — no rule, no mail, no error — so the checks
 * go all the way to a mail in the owner's inbox. The other half is restraint:
 * a rule somebody deleted or disabled must not come back, a suspended
 * organization is not mailed, and log noise with a high severity stays quiet.
 *
 * Hermetic: throwaway database, own port, mail into the mailer's test sink.
 * Cloud edition, because the backfill is the hosted service's; organizations are
 * inserted directly, so the harness also runs in the community tree.
 *   cd server && node run-e2e.js starter-rules
 */
const fs = require('fs');
const os = require('os');
const path = require('path');

const { chk, untilAsync, report, onExit, die } = require('./e2e-lib').harness();
const { waitForServer } = require('./e2e-lib');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-starter-'));
process.env.OPSCAT_DATA_DIR = tmp;
onExit(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.OPSCAT_SECRET = 'e2e-starter-secret';
process.env.PORT = '3195';
process.env.OPSCAT_EDITION = 'cloud';
process.env.OPSCAT_BASE_URL = 'https://ops.e2e.test';
process.env.OPSCAT_ADMIN_EMAIL = 'operator@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';
process.env.MAIL_TRANSPORT = 'off';

const MAILS = [];
require('./src/mailer')._setTestSink(async (msg) => { MAILS.push(msg); });
require('./src/index.js');

const q = require('./src/db/shim');
const { addMembership, getOrgSetting } = require('./src/db');
const { now, newId, DEFAULT_ORG_ID } = require('./src/util');
const pipeline = require('./src/engine/pipeline');
const { STARTER_RULES, applyStarterRules, backfillStarterRules } = require('./src/lib/starter-rules');

const quiet = { log: () => {} };
const rules = (orgId) => q.prepare('SELECT * FROM alert_rules WHERE org_id = ? ORDER BY id').all(orgId);
const mailsTo = (addr) => MAILS.filter((m) => [].concat(m.to).includes(addr));

let n = 0;
async function newOrg({ status = 'active', role = 'admin' } = {}) {
  n += 1;
  const id = newId();
  const email = `owner${n}@e2e.test`;
  await q.prepare('INSERT INTO organizations (id, name, slug, status, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(id, `Org ${n}`, `org-${n}`, status, now());
  const userId = await addUser(id, email, role);
  return { id, email, userId };
}
async function addUser(orgId, email, role) {
  const userId = newId();
  await q.prepare(`INSERT INTO users (id, org_id, email, name, role, created_at)
    VALUES (?, ?, ?, ?, ?, ?)`).run(userId, orgId, email, email.split('@')[0], role, now());
  await addMembership(userId, orgId, role);
  return userId;
}
const addRule = (orgId, { trigger = null, min = 0, enabled = 1 }) => q.prepare(`INSERT INTO alert_rules
  (org_id, name, enabled, channel, trigger_name, severity_min, cooldown_m, recipients, created_at)
  VALUES (?, 'own', ?, 'email', ?, ?, 60, '["own@e2e.test"]', ?)`).run(orgId, enabled, trigger, min, now());
const raise = (orgId, name, severity, target = null) => pipeline.ingestEvent(
  { name, device: 'web-1', target, severity, description: `${name} on web-1` }, 'agents', false, orgId);

async function main() {
  await waitForServer('http://127.0.0.1:3195');

  // ── 1. boot ──────────────────────────────────────────────────────────────
  const own = await rules(DEFAULT_ORG_ID);
  chk('boot gives the organization that already exists its rules',
    own.some((r) => r.trigger_name === 'agent_offline') && !!getOrgSetting(DEFAULT_ORG_ID, 'starter_rules'));
  chk('…but not one its own catch-all rule (critical → e-mail) already mails about',
    !own.some((r) => r.trigger_name === 'host_disk_readonly'));

  // ── 2. backfill ──────────────────────────────────────────────────────────
  const a = await newOrg();
  const suspended = await newOrg({ status: 'suspended' });
  const pending = await newOrg({ status: 'pending' });
  const ownerless = await newOrg({ role: 'analyst' });
  await addUser(a.id, 'second-admin@e2e.test', 'admin');
  await backfillStarterRules(quiet);
  const ra = await rules(a.id);
  chk('an organization without rules gets the whole set', ra.length === STARTER_RULES.length, String(ra.length));
  chk('…enabled, by e-mail, to the owner alone',
    ra.length > 0 && ra.every((r) => Number(r.enabled) === 1 && r.channel === 'email'
      && r.recipients === JSON.stringify([a.email])));
  chk('…every one on a named event, none of them a catch-all', ra.length > 0 && ra.every((r) => r.trigger_name));
  chk('suspended and pending organizations are left alone',
    (await rules(suspended.id)).length === 0 && (await rules(pending.id)).length === 0);
  chk('nobody to mail: nothing added and nothing marked, so it can still happen later',
    (await rules(ownerless.id)).length === 0 && !getOrgSetting(ownerless.id, 'starter_rules'));

  // ── 3. once ──────────────────────────────────────────────────────────────
  await q.prepare("DELETE FROM alert_rules WHERE org_id = ? AND trigger_name = 'container_down'").run(a.id);
  await backfillStarterRules(quiet);
  chk('a rule the organization deleted does not come back',
    (await rules(a.id)).length === STARTER_RULES.length - 1, String((await rules(a.id)).length));
  const twice = await newOrg();
  await Promise.all([applyStarterRules(twice.id), applyStarterRules(twice.id), applyStarterRules(twice.id)]);
  chk('concurrent callers add one set', (await rules(twice.id)).length === STARTER_RULES.length,
    String((await rules(twice.id)).length));

  // ── 4. next to rules that exist ──────────────────────────────────────────
  const b = await newOrg();
  await addRule(b.id, { trigger: 'agent_offline', enabled: 0 });
  await addRule(b.id, { min: 80, enabled: 0 });
  await applyStarterRules(b.id);
  const rb = await rules(b.id);
  chk('an event with a rule of its own is skipped, even a disabled one',
    rb.filter((r) => r.trigger_name === 'agent_offline').length === 1);
  chk('…a disabled catch-all covers nothing', rb.length === STARTER_RULES.length + 1, String(rb.length));
  const c = await newOrg();
  await addRule(c.id, { min: 0 });
  await applyStarterRules(c.id);
  chk('an enabled catch-all covers everything it reaches', (await rules(c.id)).length === 1);

  // ── 5. all the way to the inbox ──────────────────────────────────────────
  const d = await newOrg();
  await applyStarterRules(d.id);
  await raise(d.id, 'syslog_sev2', 82);
  await raise(d.id, 'host_port_exposed', 65, 'tcp/8080');
  await raise(d.id, 'host_port_exposed', 85, 'tcp/27017');
  await raise(d.id, 'agent_offline', 68);
  await raise(d.id, 'agent_offline', 68);
  await untilAsync(async () => mailsTo(d.email).length >= 2);
  await new Promise((r) => setTimeout(r, 300));     // room for a mail that should NOT come
  const got = mailsTo(d.email).map((m) => `${m.subject} ${m.html || ''}`);
  chk('the owner is mailed about the offline server and the open database, once each — and about nothing else',
    got.length === 2 && got.some((m) => /agent_offline/.test(m)) && got.some((m) => /27017/.test(m)),
    mailsTo(d.email).map((m) => m.subject).join(' | '));

  report();
}
main().catch(die);
