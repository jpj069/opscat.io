'use strict';
/* What an upstream provider's error may tell the person who asked.
 *
 * Every adapter that calls a provider — an organization's own AI or speech
 * endpoint, an SMS gateway, a push service, a chat bot API — used to put the
 * start of the provider's error BODY into the message that reaches a response,
 * a notification row or a settings screen. That is free text from a host this
 * server does not control: an HTML error page, a stack trace, a message that
 * quotes the request back (a phone number, an account id, a masked key), or
 * markup somebody hopes a screen will render.
 *
 * What the reader actually needs is the CLASS of failure — wrong key, wrong
 * model, rate limit, provider down — and that is in the status. Where the two
 * cases share a status ("wrong key" and "no quota" are both 4xx at most
 * providers), the provider's own MACHINE code tells them apart, so that is
 * carried too: `invalid_api_key` vs `model_not_found`, Twilio's 21211. Prose
 * is not.
 *
 * A code is accepted only if it looks like one. A credential is a high-entropy
 * run of letters AND digits; an error code is words or a number. So beyond the
 * strict character set, a segment (split on `_ . : -`) that mixes letters and
 * digits is refused — `sk-proj-4f9aC0ffee` is not a code, `insufficient_quota`
 * and `21211` are. The cost is the odd real code like `http2_error`, which
 * then falls back to the status phrase; that is the right way round to be wrong.
 */

const CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const mixed = (seg) => /[A-Za-z]/.test(seg) && /[0-9]/.test(seg);

/** A provider's machine code, or null. Never prose, never something credential-shaped. */
function safeCode(v) {
  if (typeof v === 'number' && Number.isInteger(v)) v = String(v);
  if (typeof v !== 'string' || !CODE_RE.test(v)) return null;
  if (v.split(/[_.:-]/).some(mixed)) return null;
  return v;
}

/**
 * The machine code in an error body, in the shapes the providers we call use:
 * OpenAI and its compatibles `{error:{code,type}}` (code is null for some
 * errors, the type then still separates them), Anthropic `{error:{type}}`,
 * Google `{error:{status}}`, Twilio and Stripe-like `{code}`, Apple `{reason}`,
 * a bare `{error:"code"}`. Accepts the raw text or the parsed value.
 * A numeric code that merely repeats the HTTP status (Google's `error.code`,
 * Mozilla's `code`) says nothing the status did not, so the next one is taken.
 */
function codeOf(body, status) {
  let b = body;
  if (typeof b === 'string') {
    try { b = JSON.parse(b); } catch { return null; }
  }
  if (!b || typeof b !== 'object') return null;
  const e = b.error;
  const candidates = [
    e && typeof e === 'object' ? e.code : undefined,
    e && typeof e === 'object' ? e.type : undefined,
    e && typeof e === 'object' ? e.status : undefined,
    typeof e === 'string' ? e : undefined,
    b.code,
    b.reason,
  ];
  for (const c of candidates) {
    const s = safeCode(c);
    if (s && s !== String(status)) return s;
  }
  return null;
}

const DEFAULT_PHRASES = {
  400: 'the provider rejected the request',
  401: 'the provider refused the key',
  403: 'the provider refused the key',
  404: 'model or endpoint not found',
  429: 'rate-limited by the provider',
};

/** The phrase for a status: a site may override single statuses (`phrases`). */
function phraseFor(status, phrases) {
  const p = { ...DEFAULT_PHRASES, ...(phrases || {}) };
  if (p[status]) return p[status];
  if (status >= 500 && status < 600) return 'the provider had an error';
  if (status >= 400 && status < 500) return p[400];
  return 'the provider answered unexpectedly';
}

/**
 * The message for a failed provider call: `<label> answered <status>: <phrase>`
 * plus ` (<code>)` when the body carried a usable one. `code` lets a site that
 * knows its provider's shape pass a code it derived itself (it is validated the
 * same way); `withCode: false` leaves it out entirely — the platform's own
 * provider, whose codes describe OUR account and are none of a tenant's business.
 */
/**
 * @param {string} label @param {number} status @param {unknown} body
 * @param {{ phrases?: Record<number, string>, code?: unknown, withCode?: boolean }} [opts]
 */
function describe(label, status, body, { phrases, code, withCode = true } = {}) {
  const c = withCode ? (code !== undefined ? safeCode(code) : codeOf(body, status)) : null;
  return `${label} answered ${status}: ${phraseFor(status, phrases)}${c ? ` (${c})` : ''}`;
}

/**
 * The server-log line for the same failure. Status and code only: the body of
 * an authentication error is exactly where a provider quotes the key it was
 * handed (masked, usually — "usually" is not a logging policy).
 */
function logLine(label, status, body, code) {
  const c = code !== undefined ? safeCode(code) : codeOf(body, status);
  return `${label} answered ${status}${c ? ` (${c})` : ''}`;
}

module.exports = { describe, codeOf, safeCode, phraseFor, logLine, CODE_RE };
