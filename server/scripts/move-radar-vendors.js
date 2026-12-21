#!/usr/bin/env node
'use strict';
/**
 * One-off: move the Radar catalog (the vendors behind the public grid) out of
 * the platform organization into an organization of its own.
 *
 * WHY. The catalog was subscribed in the platform org, which is also an ops
 * team's own workspace. 223 vendor status pages then raise `vendor_incident`
 * events there, and the team's real events drown in them — on the overview,
 * in the event list, in the app and its widgets.
 *
 * WHAT, in ONE transaction:
 *   1. every catalog vendor of the source org (slug not `custom-%`) gets the
 *      target org; its history (components, incidents, days) follows by
 *      vendor_id. A status-page mirror (`component_id`) is cleared — that
 *      component belongs to the source org.
 *   2. the setting `vendor_grid_org` names the target, so the grid reads there.
 *   3. the source org's still-open vendor events are finished the way the
 *      Finish button does it (case closed, alert chain stopped, a history line
 *      saying why), attributed to the platform, not to a person.
 *   4. one audit row in each org.
 * Custom vendors (`custom-%`) are the team's own and stay where they are.
 *
 * The running app reads settings from a cache loaded at boot, so restart it
 * afterwards — WITHOUT a rebuild, which would destroy the build stamp:
 *
 *   docker compose exec -T app node server/scripts/move-radar-vendors.js --to <org-uuid> --dry-run
 *   docker compose exec -T app node server/scripts/move-radar-vendors.js --to <org-uuid>
 *   docker compose up -d --no-build app
 *
 * Exit: 0 done (or dry run) · 1 refused or failed (nothing changed).
 * Exported `moveRadarVendors` is what e2e-vendors drives.
 */
const q = require('../src/db/shim');
const cases = require('../src/lib/cases');
const { setSetting } = require('../src/db');
const { now, isOrgId, DEFAULT_ORG_ID } = require('../src/util');

const VENDOR_EVENTS = ['vendor_incident', 'vendor_recovered'];

async function moveRadarVendors({ from = DEFAULT_ORG_ID, to, dryRun = false, at = now() }) {
  if (!isOrgId(to) || !isOrgId(from)) throw new Error('--to (and --from) must be organization ids');
  if (to === from) throw new Error('source and target are the same organization');
  const target = await q.prepare('SELECT id, name, status FROM organizations WHERE id = ?').get(to);
  if (!target) throw new Error(`no organization ${to}`);
  const source = await q.prepare('SELECT id, name FROM organizations WHERE id = ?').get(from);
  if (!source) throw new Error(`no organization ${from}`);

  const vendors = await q.prepare(`SELECT id, slug FROM vendors WHERE org_id = ? AND slug NOT LIKE 'custom-%'`).all(from);
  // A slug the target already monitors would collide on UNIQUE (org_id, slug):
  // refuse the whole move rather than leave half the catalog behind.
  const clash = await q.prepare(`SELECT v.slug FROM vendors v JOIN vendors w ON w.slug = v.slug
    WHERE v.org_id = ? AND w.org_id = ? AND v.slug NOT LIKE 'custom-%'`).all(from, to);
  if (clash.length) throw new Error(`the target already monitors ${clash.length} of these vendors (e.g. ${clash[0].slug}) — nothing moved`);
  const events = await q.prepare(`SELECT id FROM events WHERE org_id = ? AND status != 'finished'
    AND name IN (${VENDOR_EVENTS.map(() => '?').join(',')})`).all(from, ...VENDOR_EVENTS);
  const plan = { from: source.name, to: target.name, vendors: vendors.length, eventsToFinish: events.length };
  if (dryRun) return { ...plan, dryRun: true };

  let finished = 0;
  await q.withTx(async () => {
    await q.prepare(`UPDATE vendors SET org_id = ?, component_id = NULL WHERE org_id = ? AND slug NOT LIKE 'custom-%'`).run(to, from);
    // Through db.setSetting, the one writer of `settings`: inside this transaction
    // (the shim joins it), and it keeps the cache of THIS process current.
    await setSetting('vendor_grid_org', to);
    for (const e of events) {
      // eslint-disable-next-line no-await-in-loop
      const w = await q.prepare(`UPDATE events SET status = 'finished', finished_at = ?, finished_by = NULL
        WHERE id = ? AND org_id = ? AND status != 'finished'`).run(at, e.id, from);
      if (w.changes !== 1) continue;
      finished += 1;
      // eslint-disable-next-line no-await-in-loop
      await cases.closeForEvent(from, e.id, { at });
      // eslint-disable-next-line no-await-in-loop
      await q.prepare(`INSERT INTO event_timeline (org_id, event_id, ts, user_id, action, detail) VALUES (?, ?, ?, NULL, 'finish', ?)`)
        .run(from, e.id, at, `the Radar vendors moved to "${target.name}"`);
    }
    const insAudit = q.prepare('INSERT INTO audit_log (org_id, ts, user_id, action, detail) VALUES (?, ?, NULL, ?, ?)');
    await insAudit.run(from, at, 'radar_vendors_moved', `${vendors.length} vendors to "${target.name}", ${finished} vendor events finished`);
    await insAudit.run(to, at, 'radar_vendors_moved', `${vendors.length} vendors from "${source.name}"`);
  });
  return { ...plan, eventsFinished: finished };
}

module.exports = { moveRadarVendors };

if (require.main === module) {
  const args = process.argv.slice(2);
  const val = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : undefined; };
  moveRadarVendors({ to: val('--to'), from: val('--from') || DEFAULT_ORG_ID, dryRun: args.includes('--dry-run') })
    .then((r) => {
      console.log(JSON.stringify(r, null, 2));
      if (!r.dryRun) console.log('\nNow restart the app WITHOUT a rebuild: docker compose up -d --no-build app');
      process.exit(0);
    })
    .catch((e) => { console.error(`refused: ${e.message}`); process.exit(1); });
}
