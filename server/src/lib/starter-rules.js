'use strict';
/* The alert rules an organization starts with.
 *
 * OpsCat only ever told somebody about a problem if a rule said so, and a new
 * organization had none: its database could sit open on the internet for a week
 * with seven active events and nobody mailed (found on opscat.io, 2026-12-21,
 * where no organization created through signup had a single rule). A monitoring
 * product that stays silent until it is configured looks exactly like one with
 * nothing to report.
 *
 * So every organization gets this set once: at creation, and — for the ones that
 * already existed on the hosted service — at the first boot that knows the set.
 *
 * What is in it, and what is deliberately not:
 *
 *  - NAMED triggers only, never "anything above 60". The severity bands are full
 *    of log noise (`syslog_sev2` is severity 82 and is, in practice, a port
 *    scanner hanging up on sshd), and a mailbox that fills on day one is a
 *    mailbox somebody filters on day two.
 *  - Conditions a person has to act on: something is down, or will be.
 *  - Long cooldowns. A cooldown is also the REPEAT interval of a condition that
 *    persists, because the event keeps getting hits. An outage repeats every six
 *    hours, a standing condition (a full disk) once a day.
 *
 * Applied once per organization, recorded in the `starter_rules` setting. The
 * mark is what makes them the organization's own from then on: edit, disable or
 * delete one and it stays that way, on every later boot.
 */
const q = require('../db/shim');
const { getOrgSetting, setOrgSetting } = require('../db');
const { now } = require('../util');

const MARK = 'starter_rules';
const VERSION = '1';
const OUTAGE_M = 360;
const STANDING_M = 1440;

// `severity` is what the event is raised at — used to decide whether a rule the
// organization already has would mail it (see `covered`).
const STARTER_RULES = [
  { name: 'Server offline', trigger: 'agent_offline', severity: 68, min: 60, cooldown: OUTAGE_M },
  { name: 'Check failing', trigger: 'synthetic_check_failed', severity: 70, min: 60, cooldown: OUTAGE_M },
  { name: 'Heartbeat missed', trigger: 'heartbeat_missed', severity: 70, min: 60, cooldown: OUTAGE_M },
  { name: 'SNMP device unreachable', trigger: 'snmp_unreachable', severity: 75, min: 60, cooldown: OUTAGE_M },
  { name: 'Container down', trigger: 'container_down', severity: 65, min: 60, cooldown: OUTAGE_M },
  { name: 'Out of memory', trigger: 'out_of_memory', severity: 85, min: 60, cooldown: OUTAGE_M },
  { name: 'Disk almost full', trigger: 'host_disk_high', severity: 75, min: 60, cooldown: STANDING_M },
  { name: 'Disk filling up', trigger: 'host_disk_filling', severity: 70, min: 60, cooldown: STANDING_M },
  { name: 'Disk read-only', trigger: 'host_disk_readonly', severity: 85, min: 60, cooldown: STANDING_M },
  { name: 'Disk missing', trigger: 'host_disk_missing', severity: 80, min: 60, cooldown: STANDING_M },
  { name: 'Certificate expiring', trigger: 'tls_cert_expiring', severity: 60, min: 60, cooldown: STANDING_M },
  // min 80 on purpose: only a port that should never face the internet (a
  // database, the Docker API — engine/exposure.js) is worth an unasked mail.
  { name: 'Database or admin port open to the internet', trigger: 'host_port_exposed', severity: 85, min: 80,
    cooldown: STANDING_M },
];

/* Does a rule the organization already has decide this event? A rule on the same
 * event does, whatever its state — a DISABLED one is somebody saying no. So does
 * an enabled catch-all that reaches the event's severity; a second mail about the
 * same thing is not a service. */
function covered(rule, starter) {
  if (rule.trigger_name) return rule.trigger_name === starter.trigger;
  return Number(rule.enabled) === 1 && Number(rule.severity_min) <= starter.severity;
}

const ownerOf = q.prepare(`SELECT u.email FROM memberships m JOIN users u ON u.id = m.user_id
  WHERE m.org_id = ? AND m.role = 'admin' AND u.active = 1 ORDER BY m.created_at, u.created_at, u.id LIMIT 1`);
const rulesOf = q.prepare('SELECT trigger_name, enabled, severity_min FROM alert_rules WHERE org_id = ?');
const insRule = q.prepare(`INSERT INTO alert_rules (org_id, name, enabled, channel, trigger_name, severity_min,
  cooldown_m, recipients, created_at) VALUES (?, ?, 1, 'email', ?, ?, ?, ?, ?)`);

const lockOrg = q.prepare('SELECT id FROM organizations WHERE id = ? FOR UPDATE');

/**
 * Give an organization its starter rules, once. Returns how many were added.
 * Without an active admin there is nobody to mail: nothing is added and nothing
 * is marked, so a later call can still do it.
 */
async function applyStarterRules(orgId) {
  if (getOrgSetting(orgId, MARK)) return 0;
  const owner = await ownerOf.get(orgId);
  if (!owner || !owner.email) return 0;
  let added = 0;
  await q.withTx(async () => {
    // Two callers (a boot and an approval) must not both find the set missing:
    // the second waits here and then reads the first one's mark.
    await lockOrg.get(orgId);
    if (getOrgSetting(orgId, MARK)) return;
    const existing = await rulesOf.all(orgId);
    const t = now();
    for (const s of STARTER_RULES) {
      if (existing.some((r) => covered(r, s))) continue;
      await insRule.run(orgId, s.name, s.trigger, s.min, s.cooldown, JSON.stringify([owner.email]), t);
      added += 1;
    }
    await setOrgSetting(orgId, MARK, VERSION);
  });
  return added;
}

/** The same, for a caller whose own work is already done and must not fail over it. */
async function tryStarterRules(orgId) {
  try { return await applyStarterRules(orgId); } catch (e) {
    console.error(`[starter-rules] ${orgId} failed:`, e.message);   // the next boot tries again
    return 0;
  }
}

/**
 * Boot: the organizations that existed before the set did. Hosted service only —
 * a self-hosted instance that is upgraded did not ask to be mailed, and its
 * operator configured alerting themselves. Active organizations only; one that is
 * suspended gets them when it is reactivated (routes/superadmin.js).
 */
async function backfillStarterRules({ log = console.log } = {}) {
  if (!require('../edition').isCloud()) return;
  for (const o of await q.prepare("SELECT id FROM organizations WHERE status = 'active' ORDER BY created_at").all()) {
    const n = await tryStarterRules(o.id);
    if (n) log(`[starter-rules] ${o.id}: added ${n}`);
  }
}

module.exports = { STARTER_RULES, covered, applyStarterRules, tryStarterRules, backfillStarterRules };
