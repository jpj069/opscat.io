'use strict';
/* A wall-clock bound on SYNCHRONOUS work, for the one place this server runs
 * somebody else's program on its own thread: a tenant's regular expression.
 *
 * A classifier pattern is typed by an org admin and executed against every line
 * that org ingests. V8's regex engine backtracks, so `(a+)+$` against forty
 * `a`s and a `!` does not return — and there is one event loop for every tenant.
 * Nothing in the language can bound a regex: no timeout argument, no step
 * counter, and a `Date.now()` check between two `exec` calls is not consulted
 * during the one that never ends.
 *
 * What CAN stop it is V8's own termination request, which `node:vm` exposes as
 * the `timeout` option: a watchdog thread calls `TerminateExecution()` on the
 * isolate, and the backtracking loop checks for that on every backtrack. The
 * termination unwinds everything on the stack up to the `runInContext` call —
 * including HOST functions called from inside it, which is what makes this a
 * general wrapper rather than something the regex has to be moved into a
 * context for. Measured on Node 22: the pattern above is interrupted at the
 * budget, to the millisecond, and the thread carries on.
 *
 * Three properties to know before calling it:
 *
 *   - It costs a thread per call (~120 µs measured), so it wraps a BATCH, never
 *     a line. Per line it would be 250x the cost of the work it guards.
 *   - A terminated function is not unwound politely: no `catch`, and no
 *     `finally` either (measured). The function must therefore own no invariant
 *     — build local values, return them, touch nothing shared. Whatever it had
 *     written to a module variable when it died stays written, which is exactly
 *     how the caller learns which rule was running.
 *   - An ordinary exception thrown by the function passes through unchanged.
 *
 * The two alternatives were measured and rejected. V8's linear-time engine
 * (`--enable-experimental-regexp-engine`, the `l` flag) refuses every pattern
 * carrying the `i` flag on this Node version — and `i` is the default for every
 * rule ever written. A third-party engine would be a native dependency in the
 * image build, on the ingest hot path, to replace a facility the runtime has.
 */
const vm = require('node:vm');

const context = vm.createContext(Object.create(null));
const call = new vm.Script('f()');

/**
 * Run `fn()` synchronously, giving up after `ms` of wall-clock time.
 * @template T
 * @param {() => T} fn must be synchronous and own no cleanup (see above)
 * @param {number} ms
 * @returns {{ok: true, value: T} | {ok: false}}
 */
function withDeadline(fn, ms) {
  const outer = context.f;   // a guarded function may itself call withDeadline
  context.f = fn;
  try {
    return { ok: true, value: call.runInContext(context, { timeout: ms }) };
  } catch (e) {
    if (e && e.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') return { ok: false };
    throw e;
  } finally {
    context.f = outer;
  }
}

module.exports = { withDeadline };
