'use strict';
// LLM client (OpenAI-compatible chat completions). Resolution order for the
// effective config: org override (org_settings) -> platform default (global
// settings, set by a super-admin) -> not configured. Base URL points at the
// API root (e.g. https://openrouter.ai/api/v1); we append /chat/completions.
// API keys are stored AES-256-GCM-encrypted (util.encrypt) and never leave
// the server — status endpoints only ever report hasKey booleans.
const { getSetting, setSetting, getOrgSetting, setOrgSetting } = require('./db');
const config = require('./config');
const { encrypt, decrypt } = require('./util');
const { safeFetch } = require('./lib/ssrf');
const edition = require('./edition');
const providerError = require('./lib/provider-error');

const KEYS = { base: 'ai_base_url', model: 'ai_model', key: 'ai_api_key_enc' };

function readScope(get, scopeArgs) {
  const baseUrl = get(...scopeArgs, KEYS.base) || '';
  const model = get(...scopeArgs, KEYS.model) || '';
  const keyEnc = get(...scopeArgs, KEYS.key) || '';
  return { baseUrl: baseUrl.replace(/\/+$/, ''), model, keyEnc };
}

// Effective config for an org: {baseUrl, model, apiKey, source} or null.
function resolveConfig(orgId) {
  for (const [source, scope] of [
    ['org', readScope((o, k) => getOrgSetting(o, k), [orgId])],
    ['platform', readScope((k) => getSetting(k), [])],
  ]) {
    if (scope.baseUrl && scope.model && scope.keyEnc) {
      let apiKey;
      try { apiKey = decrypt(scope.keyEnc, config.secret); } catch { continue; }
      return { baseUrl: scope.baseUrl, model: scope.model, apiKey, source };
    }
  }
  return null;
}

// Public (key-free) view for settings UIs: what is set, not the secrets.
function statusFor(orgId) {
  const org = readScope((o, k) => getOrgSetting(o, k), [orgId]);
  const platform = readScope((k) => getSetting(k), []);
  const effective = resolveConfig(orgId);
  return {
    org: { baseUrl: org.baseUrl, model: org.model, hasKey: !!org.keyEnc },
    platformConfigured: !!(platform.baseUrl && platform.model && platform.keyEnc),
    effectiveSource: effective ? effective.source : null,
    effectiveModel: effective ? effective.model : null,
  };
}

async function saveOrgConfig(orgId, { baseUrl, model, apiKey }) {
  if (baseUrl !== undefined) await setOrgSetting(orgId, KEYS.base, String(baseUrl).trim());
  if (model !== undefined) await setOrgSetting(orgId, KEYS.model, String(model).trim());
  if (apiKey !== undefined) {
    await setOrgSetting(orgId, KEYS.key, apiKey ? encrypt(apiKey, config.secret) : '');
  }
}

async function savePlatformConfig({ baseUrl, model, apiKey }) {
  if (baseUrl !== undefined) await setSetting(KEYS.base, String(baseUrl).trim());
  if (model !== undefined) await setSetting(KEYS.model, String(model).trim());
  if (apiKey !== undefined) await setSetting(KEYS.key, apiKey ? encrypt(apiKey, config.secret) : '');
}

function platformStatus() {
  const p = readScope((k) => getSetting(k), []);
  return { baseUrl: p.baseUrl, model: p.model, hasKey: !!p.keyEnc };
}

// Platform scope only — no org fallback. For the super-admin's "does the
// platform default work" test button; orgs keep resolveConfig's chain.
function resolvePlatform() {
  const p = readScope((k) => getSetting(k), []);
  if (!(p.baseUrl && p.model && p.keyEnc)) return null;
  try { return { baseUrl: p.baseUrl, model: p.model, apiKey: decrypt(p.keyEnc, config.secret), source: 'platform' }; }
  catch { return null; }
}

// OpenAI-compatible chat call. Returns the assistant message content (string).
// Throws with a safe message (no key material) on any failure.
async function chat(orgId, messages, opts) {
  const cfg = resolveConfig(orgId);
  if (!cfg) throw new Error('no LLM configured (set one in Settings → AI & Voice, or ask the platform admin)');
  return callChat(cfg, messages, opts);
}

async function chatPlatform(messages, opts) {
  const cfg = resolvePlatform();
  if (!cfg) throw new Error('no platform LLM configured');
  return callChat(cfg, messages, opts);
}

/* ONE place the provider is called from, because the URL has two very different
 * authors. The PLATFORM's base URL was typed by the operator and may point
 * wherever the operator likes — a model on the internal network included. An
 * ORG's base URL was typed by a tenant, and this server then fetches it and
 * hands the answer back to that tenant's browser: a read primitive into the
 * host's own network, which is a stronger position than the blind request
 * `safeFetch` exists to stop. It went out through bare `fetch` until the 2026-12
 * review.
 *
 * So an org-scoped URL goes through the guard — public addresses only, on the
 * connection that was checked, and no redirects (a provider API has no reason
 * to send one, and following it would carry the Authorization header along).
 * On the community edition private space stays allowed: a self-hoster's model
 * on the LAN is the normal case there, org scope is the only scope its UI
 * offers, and the operator and the tenant are the same person.
 *
 * And an upstream error BODY is never quoted back (lib/provider-error.js). It
 * used to be, 200 characters of it, for an org's own provider — "wrong key" and
 * "wrong model" were told apart by exactly that text. The status tells them
 * apart nearly as well, and the provider's machine code (`invalid_api_key`,
 * `model_not_found`) does the rest without relaying prose from a host the
 * tenant chose: an HTML error page, a quoted request, a masked key. The
 * platform's provider gets the status phrase and NOT the code — its codes
 * describe the platform's account. Neither is logged beyond status and code.
 */
async function providerPost(cfg, path, { headers, body, timeoutMs, label }) {
  const url = `${cfg.baseUrl}${path}`;
  let status;
  let text;
  if (cfg.source === 'org') {
    let resp;
    try {
      resp = await safeFetch(url, {
        method: 'POST', headers, body, timeoutMs, maxRedirects: 0,
        maxBodyBytes: 1024 * 1024, allowPrivate: edition.isCommunity(),
      });
    } catch (e) {
      if (e.name === 'AbortError') throw new Error(`${label} endpoint timed out after ${timeoutMs}ms`);
      throw new Error(`${label} endpoint not reachable: ${String(e.code || e.message).slice(0, 120)}`);
    }
    status = resp.status;
    text = resp.text;
  } else {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const resp = await fetch(url, { method: 'POST', signal: ctl.signal, headers, body });
      status = resp.status;
      text = await resp.text().catch(() => '');
    } catch (e) {
      if (e.name === 'AbortError') throw new Error(`${label} endpoint timed out after ${timeoutMs}ms`);
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }
  if (status < 200 || status >= 300) {
    if (cfg.source !== 'org') console.error(providerError.logLine(`${label} provider`, status, text));
    throw new Error(cfg.source === 'org'
      ? providerError.describe(`${label} endpoint`, status, text)
      : providerError.describe(`${label} provider`, status, text, { withCode: false }));
  }
  try { return JSON.parse(text); } catch { throw new Error(`${label} response was not JSON`); }
}

async function callChat(cfg, messages, { maxTokens = 512, temperature = 0, timeoutMs = 30000 } = {}) {
  const data = await providerPost(cfg, '/chat/completions', {
    label: 'LLM', timeoutMs,
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${cfg.apiKey}` },
    body: JSON.stringify({ model: cfg.model, messages, max_tokens: maxTokens, temperature }),
  });
  const content = data?.choices?.[0]?.message?.content;
  if (typeof content !== 'string') throw new Error('LLM response carried no message content');
  return content;
}

module.exports = {
  resolveConfig, resolvePlatform, statusFor, saveOrgConfig, savePlatformConfig, platformStatus, chat, chatPlatform,
  providerPost,
};
