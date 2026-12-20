'use strict';
/* A per-key allowance that resets with the UTC day — counted in memory,
 * written behind to PostgreSQL.
 *
 * What it bounds is counted on a hot path (mail an organization causes, events
 * pushed straight at the event endpoints, speech chunks on the platform's key),
 * so `take` never waits for the database: the decision is made from memory,
 * synchronously, exactly as before.
 *
 * What memory alone could not do is survive a restart. Every deploy forgave the
 * day so far — a tenant at 99 of 100 mails had 100 again after the next merge
 * to `main` — and a second app container would have given every organization
 * its allowance once per container. So the counts are WRITTEN BEHIND:
 *
 *   - `flush()` runs every minute (`start()`) and writes the DELTA each key took
 *     since the last flush, `n = n + delta`, never the absolute value. Two
 *     processes adding into one row therefore add up instead of overwriting
 *     each other, and the row's total comes back (`RETURNING`) and becomes this
 *     process's count — so each container learns what the others spent, up to
 *     their last flush.
 *   - `load()` runs at boot, before the app listens, and seeds today's counts.
 *   - SIGTERM / SIGINT flush once more before the process exits, which is how a
 *     deploy stops the container. A hard crash loses at most the last minute.
 *
 * A delta that fails to write is NOT dropped: it goes back into `pending` and
 * the next flush carries it. Entries are keyed by (key, day), so a flush that
 * runs after midnight still writes yesterday's remainder into yesterday's row.
 *
 * `take` is all-or-nothing: a batch that does not fit takes NOTHING, because a
 * page that reached an arbitrary first few of its recipients is worse than one
 * that says it was refused. `first` (the audit line on the first refusal of a
 * day) is persisted too, so a restart does not audit the same refusal again.
 *
 * Rows older than a week are pruned by engine/retention.js.
 */
const DAY_MS = 86400000;
const FLUSH_MS = 60 * 1000;
const SHUTDOWN_GRACE_MS = 5000;

function createRegistry(opts = {}) {
  const db = () => opts.q || require('../db/shim');
  const budgets = new Map(); // name -> internal state
  const seeds = new Map();   // name -> rows loaded before the budget registered
  let chain = /** @type {Promise<unknown>} */ (Promise.resolve());
  let upsert = null;
  let timer = null;

  function stmt() {
    if (!upsert) {
      upsert = db().prepare(`INSERT INTO day_budgets (budget, key, day, n, told) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (budget, key, day) DO UPDATE
          SET n = day_budgets.n + EXCLUDED.n, told = day_budgets.told OR EXCLUDED.told
        RETURNING n, told`);
    }
    return upsert;
  }

  function seedInto(state, row) {
    const id = `${row.key}\0${Number(row.day)}`;
    let s = state.spent.get(id);
    if (!s) { s = { key: String(row.key), day: Number(row.day), n: 0, pending: 0, told: false, toldDirty: false }; state.spent.set(id, s); }
    s.n = Number(row.n) + s.pending;
    if (row.told) s.told = true;
  }

  /** A named allowance. Unnamed budgets are not persisted (tests, scratch). */
  function dayBudget(name) {
    const state = { name: name || null, spent: new Map() };
    if (name) {
      if (budgets.has(name)) throw new Error(`day budget "${name}" is already registered`);
      budgets.set(name, state);
      for (const row of seeds.get(name) || []) seedInto(state, row);
      seeds.delete(name);
    }
    return {
      /** -> { ok, limit, used, first }. `first` is true once per key per day, on the first refusal. */
      take(key, n, limit, at = Date.now()) {
        if (limit === -1) return { ok: true, limit, used: 0, first: false };
        const day = at - (at % DAY_MS);
        const k = String(key);
        const id = `${k}\0${day}`;
        let s = state.spent.get(id);
        if (!s) { s = { key: k, day, n: 0, pending: 0, told: false, toldDirty: false }; state.spent.set(id, s); }
        if (s.n + n > limit) {
          const first = !s.told;
          if (first) { s.told = true; s.toldDirty = true; }
          return { ok: false, limit, used: s.n, first };
        }
        s.n += n;
        s.pending += n;
        return { ok: true, limit, used: s.n, first: false };
      },
      /** Tests only: forget everything this process counted. */
      reset() { state.spent.clear(); },
    };
  }

  async function flushOnce(at) {
    const today = at - (at % DAY_MS);
    let written = 0, failed = 0;
    for (const state of budgets.values()) {
      for (const [id, s] of state.spent) {
        if (s.pending === 0 && !s.toldDirty) {
          if (s.day < today) state.spent.delete(id); // yesterday, fully written
          continue;
        }
        // Snapshot the delta BEFORE the await: a take that lands while the
        // write is in flight adds to `pending` again and is carried next time.
        const d = s.pending, told = s.toldDirty;
        s.pending -= d;
        s.toldDirty = false;
        try {
          const row = await stmt().get(state.name, s.key, s.day, d, told);
          s.n = Number(row.n) + s.pending;
          if (row.told) s.told = true;
          written++;
        } catch (e) {
          s.pending += d;
          if (told) s.toldDirty = true;
          failed++;
          if (failed === 1) console.error(`day budget flush failed (${state.name}):`, e.message);
        }
      }
    }
    return { written, failed };
  }

  /** Write every pending delta. Serialised: a shutdown flush waits for the timer's. */
  function flush(at = Date.now()) {
    const run = chain.then(() => flushOnce(at), () => flushOnce(at));
    chain = run.catch(() => {});
    return run;
  }

  /** Seed today's counts from the table. Called at boot, before the app listens. */
  async function load(at = Date.now()) {
    const today = at - (at % DAY_MS);
    const rows = await db().prepare('SELECT budget, key, day, n, told FROM day_budgets WHERE day = ?').all(today);
    for (const row of rows) {
      const state = budgets.get(row.budget);
      if (state) seedInto(state, row);
      else { if (!seeds.has(row.budget)) seeds.set(row.budget, []); seeds.get(row.budget).push(row); }
    }
    return rows.length;
  }

  /** The minute timer, plus one last flush when the process is told to stop. */
  function start({ signals = true } = {}) {
    if (timer) return;
    timer = setInterval(() => { flush().catch(() => {}); }, FLUSH_MS);
    timer.unref();
    if (!signals) return;
    let stopping = false;
    const onSignal = (sig) => {
      if (stopping) return;
      stopping = true;
      // Without a handler node exits on SIGINT and IGNORES SIGTERM as PID 1 in
      // a container (the kernel does not apply default actions to PID 1), so
      // `docker stop` waited its ten seconds and sent SIGKILL. Either way the
      // process has to end here, flushed or not — with the conventional
      // 128 + signal code, so an interrupted harness never reads as a pass.
      const code = 128 + (sig === 'SIGINT' ? 2 : 15);
      const guard = setTimeout(() => process.exit(code), SHUTDOWN_GRACE_MS);
      guard.unref();
      flush().catch(() => {}).finally(() => process.exit(code));
    };
    process.on('SIGTERM', onSignal);
    process.on('SIGINT', onSignal);
  }

  function stop() { if (timer) clearInterval(timer); timer = null; }

  return { dayBudget, flush, load, start, stop };
}

const registry = createRegistry();

module.exports = {
  dayBudget: registry.dayBudget,
  flush: registry.flush,
  load: registry.load,
  start: registry.start,
  stop: registry.stop,
  createRegistry,
  DAY_MS,
  FLUSH_MS,
};
