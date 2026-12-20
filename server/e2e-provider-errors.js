'use strict';
/* What an upstream provider's error is allowed to tell the person who asked.
 *
 * ── Why this file exists ───────────────────────────────────────────
 *
 * For an organization's OWN AI or speech endpoint, `llm.js` used to put the
 * first 200 characters of the upstream's error body into the answer an admin
 * sees — and, through the Bridge transcription route, into the answer ANY
 * member sees. The reasoning was sound ("wrong key" and "wrong model" were
 * told apart by exactly that text) and the result was a relay of free text
 * from a host a tenant chose: an HTML error page, a stack trace, a message that
 * quotes the request back, or markup somebody hopes a screen will render. The
 * same shape lived in six more adapters — Twilio, Vonage, Telegram, Pushover,
 * the Web Push service (a URL a browser hands us) and the platform's Stripe
 * account, whose prose reached a tenant admin's billing page — and, a few
 * characters at a time, in V8's own JSON.parse error on a vendor feed.
 *
 * `lib/provider-error.js` replaces all of it with one rule: the STATUS, as a
 * fixed phrase, plus the provider's MACHINE code when the body carries one that
 * looks like a code. That keeps `invalid_api_key` and `model_not_found` apart
 * without relaying a word of prose. The platform's own providers get the phrase
 * and no code — their codes describe our account.
 *
 * ── What is checked ────────────────────────────────────────────────
 *
 * For every status class: the right phrase. For every site: the machine code
 * IS carried, and the prose, the markup, the HTML page and anything
 * credential-shaped is NOT — the absence half is the claim, because a message
 * that is merely CORRECT could still be followed by the body. Codes with
 * spaces, markup, 65 characters or a letters-and-digits segment are dropped.
 * The server log is held to the same standard: status and code, never the
 * body (an authentication error is where a provider quotes the key).
 *
 * ── How it is driven ───────────────────────────────────────────────
 *
 * No server of ours is booted. The AI and speech endpoints are a stub HTTP
 * server on loopback (port 0), reached the way a self-hoster reaches a model on
 * the LAN: the COMMUNITY edition with `OPSCAT_ALLOW_PRIVATE_TARGETS=1`, i.e.
 * through the real guarded connection. The fixed-host providers (Twilio,
 * Vonage, Telegram, Pushover, Stripe) are stubbed on `global.fetch` for their
 * hosts only; the Web Push library is stubbed on its module object. Everything
 * between the stub and the thrown message is the real code. The database is
 * the runner's throwaway one — the configs live in settings.
 *
 *   cd server && node run-e2e.js provider-errors
 */
process.env.OPSCAT_EDITION = 'community';
process.env.OPSCAT_ALLOW_PRIVATE_TARGETS = '1';
process.env.OPSCAT_SECRET = 'e2e-provider-errors-secret';
process.env.MAIL_TRANSPORT = 'off';

const http = require('node:http');
const { chk, report, die } = require('./e2e-lib').harness();

const refused = async (fn) => { try { await fn(); return null; } catch (e) { return e; } };
const msgOf = (e) => (e ? String(e.message) : 'ANSWERED');

// What a provider writes into an error body that must never reach a reader.
const LEAKS = ['Incorrect API key', 'sk-proj-', 'platform.openai.com', '<', 'nginx', '10.0.0.12',
  'Bearer', 'lorem', '+4915112345678', 'Bad Credentials', 'blocked by', 'identifier',
  '5042853c', 'No such customer', 'cus_PLATFORM', 'VAPID', 'credentials'];
const leaked = (s) => LEAKS.filter((l) => String(s).includes(l));

// ── 1. the helper, with no provider in the picture ──────────────────────────
function helperChecks() {
  const pe = require('./src/lib/provider-error');
  /** @type {[number, RegExp][]} */
  const phrases = [
    [400, /rejected the request/], [401, /refused the key/], [403, /refused the key/],
    [404, /model or endpoint not found/], [429, /rate-limited/], [500, /provider had an error/],
    [503, /provider had an error/], [422, /rejected the request/], [302, /answered unexpectedly/],
  ];
  for (const [status, re] of phrases) {
    chk(`status ${status} → ${re.source}`, re.test(pe.describe('X', status, '')), pe.describe('X', status, ''));
  }
  chk('a code of 64 characters is a code', pe.safeCode('a'.repeat(64)) === 'a'.repeat(64));
  chk('…and one of 65 is not', pe.safeCode('a'.repeat(65)) === null);
  chk('a numeric code is carried (Twilio 21211)', pe.safeCode(21211) === '21211');
  chk('a code with a space is dropped', pe.safeCode('model not found') === null);
  chk('a code with markup is dropped', pe.safeCode('<b>x</b>') === null);
  chk('a credential-shaped code (letters AND digits in one run) is dropped',
    pe.safeCode('sk-proj-4f9aC0ffeeB4be') === null && pe.safeCode('AKIA2EXAMPLE7KEY') === null);
  chk('…while word codes pass', pe.safeCode('insufficient_quota') === 'insufficient_quota'
    && pe.safeCode('PERMISSION_DENIED') === 'PERMISSION_DENIED' && pe.safeCode('user:invalid') === 'user:invalid');
  chk('Google shape: the status-echoing numeric code is skipped for the named one',
    pe.codeOf({ error: { code: 403, message: 'The caller does not have permission', status: 'PERMISSION_DENIED' } }, 403)
      === 'PERMISSION_DENIED');
  chk('an HTML body yields no code', pe.codeOf('<html><body>oops</body></html>', 500) === null);
  chk('the log line carries status and code, not the body',
    pe.logLine('L', 401, '{"error":{"message":"Incorrect API key provided: sk-proj-xx","code":"invalid_api_key"}}')
      === 'L answered 401 (invalid_api_key)');
}

// ── the stub provider (an OpenAI-shaped endpoint on loopback) ───────────────
// The scenario is the first path segment, so each base URL is one behaviour.
const big = `lorem ipsum ${'dolor sit amet '.repeat(400)} Authorization: Bearer sk-live-000 trailing`;
const SCENARIOS = {
  s401: [401, 'application/json', { error: { message: 'Incorrect API key provided: sk-proj-****WXYZ. You can find your API key at https://platform.openai.com/account/api-keys.', type: 'invalid_request_error', code: 'invalid_api_key' } }],
  s404: [404, 'application/json', { error: { message: 'The model `gpt-9` does not exist or you do not have access to it.', type: 'invalid_request_error', code: 'model_not_found' } }],
  s429: [429, 'application/json', { error: { message: 'You exceeded your current quota, please check your plan.', type: 'insufficient_quota', code: 'insufficient_quota' } }],
  s400: [400, 'application/json', { error: { message: '<script>alert(1)</script> bad max_tokens', type: 'invalid_request_error', code: null } }],
  s500: [500, 'text/html', '<html><head><title>502 Bad Gateway</title></head><body><h1>Bad Gateway</h1><hr>nginx/1.25 upstream 10.0.0.12:8080</body></html>'],
  s503: [503, 'text/plain', big],
  santh: [401, 'application/json', { type: 'error', error: { type: 'authentication_error', message: 'invalid x-api-key' } }],
  sollama: [404, 'application/json', { error: 'model "llama9" not found, try pulling it first' }],
  sspace: [422, 'application/json', { error: { code: 'model not found here', message: 'lorem' } }],
  smarkup: [400, 'application/json', { error: { code: '<img src=x onerror=alert(1)>', message: 'lorem' } }],
  slong: [400, 'application/json', { error: { code: 'a'.repeat(65), message: 'lorem' } }],
  ssecret: [401, 'application/json', { error: { code: 'sk-proj-4f9aC0ffeeB4be', message: 'Incorrect API key provided' } }],
};

function startStub() {
  const srv = http.createServer((req, res) => {
    const name = req.url.split('/')[1];
    req.resume();
    req.on('end', () => {
      if (name === 'hang') return; // never answers — the timeout path
      if (name === 'ok') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ choices: [{ message: { content: 'ok' } }], text: 'hello' }));
      }
      const sc = SCENARIOS[name];
      if (!sc) { res.writeHead(418); return res.end(); }
      res.writeHead(sc[0], { 'content-type': sc[1] });
      res.end(typeof sc[2] === 'string' ? sc[2] : JSON.stringify(sc[2]));
    });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv)));
}

// console.error captured while a block runs — the server log is held to the
// same standard as the answer.
async function capturingLog(fn) {
  const lines = [];
  const real = console.error;
  console.error = (...a) => { lines.push(a.map(String).join(' ')); };
  try { return { value: await fn(), lines }; } finally { console.error = real; }
}

// ── 2. the AI endpoint: an organization's own, through the real path ────────
async function llmChecks(orgId, base) {
  const llm = require('./src/llm');
  const ask = async (scenario, opts) => {
    await llm.saveOrgConfig(orgId, { baseUrl: `${base}/${scenario}`, model: 'gpt-x', apiKey: 'org-key' });
    return refused(() => llm.chat(orgId, [{ role: 'user', content: 'hi' }], { maxTokens: 4, timeoutMs: 1500, ...opts }));
  };

  // the path works at all — otherwise every absence below is vacuous
  await llm.saveOrgConfig(orgId, { baseUrl: `${base}/ok`, model: 'gpt-x', apiKey: 'org-key' });
  chk('AI: the org endpoint answers through the guarded path', await llm.chat(orgId, [{ role: 'user', content: 'hi' }]) === 'ok');

  const { value: e401, lines: orgLog } = await capturingLog(() => ask('s401'));
  chk('AI 401: status + "refused the key" + the code invalid_api_key',
    /^LLM endpoint answered 401: the provider refused the key \(invalid_api_key\)$/.test(msgOf(e401)), msgOf(e401));
  chk('AI 401: none of the provider\'s prose — no masked key, no URL', leaked(msgOf(e401)).length === 0, leaked(msgOf(e401)).join(','));
  chk('AI: an org\'s own provider failing writes no body to the server log',
    orgLog.every((l) => leaked(l).length === 0), orgLog.join(' | '));
  const e404 = await ask('s404');
  chk('AI 404: "model or endpoint not found" + model_not_found',
    /answered 404: model or endpoint not found \(model_not_found\)$/.test(msgOf(e404)), msgOf(e404));
  chk('AI: "wrong key" and "wrong model" are still told apart', msgOf(e401) !== msgOf(e404));
  const e429 = await ask('s429');
  chk('AI 429: "rate-limited by the provider" + insufficient_quota',
    /answered 429: rate-limited by the provider \(insufficient_quota\)$/.test(msgOf(e429)), msgOf(e429));
  const e400 = await ask('s400');
  chk('AI 400: "rejected the request", the type standing in for a null code',
    /answered 400: the provider rejected the request \(invalid_request_error\)$/.test(msgOf(e400)), msgOf(e400));
  chk('AI 400: the <script> in the message is not in the answer', !msgOf(e400).includes('<'), msgOf(e400));
  const e500 = await ask('s500');
  chk('AI 500 (an HTML page): "the provider had an error" and nothing else',
    msgOf(e500) === 'LLM endpoint answered 500: the provider had an error', msgOf(e500));
  chk('AI 500: no markup, no internal address, no server banner', leaked(msgOf(e500)).length === 0, leaked(msgOf(e500)).join(','));
  const e503 = await ask('s503');
  chk('AI 503 (6 KB of prose ending in a bearer token): the phrase only',
    msgOf(e503) === 'LLM endpoint answered 503: the provider had an error', msgOf(e503));
  const eAnth = await ask('santh');
  chk('AI: the Anthropic shape carries its type (authentication_error)',
    /answered 401: the provider refused the key \(authentication_error\)$/.test(msgOf(eAnth)), msgOf(eAnth));
  const eOll = await ask('sollama');
  chk('AI: a bare prose `error` (Ollama) is not a code — phrase only',
    msgOf(eOll) === 'LLM endpoint answered 404: model or endpoint not found', msgOf(eOll));
  const eSpace = await ask('sspace');
  chk('AI: a "code" with spaces is dropped', msgOf(eSpace) === 'LLM endpoint answered 422: the provider rejected the request', msgOf(eSpace));
  const eMark = await ask('smarkup');
  chk('AI: a "code" with markup is dropped', msgOf(eMark) === 'LLM endpoint answered 400: the provider rejected the request', msgOf(eMark));
  const eLong = await ask('slong');
  chk('AI: a 65-character "code" is dropped', msgOf(eLong) === 'LLM endpoint answered 400: the provider rejected the request', msgOf(eLong));
  const eSec = await ask('ssecret');
  chk('AI: a credential-shaped "code" is dropped',
    msgOf(eSec) === 'LLM endpoint answered 401: the provider refused the key', msgOf(eSec));
  const eHang = await ask('hang', { timeoutMs: 300 });
  chk('AI: a provider that never answers is a timeout, as before', /timed out after 300ms/.test(msgOf(eHang)), msgOf(eHang));
  await llm.saveOrgConfig(orgId, { baseUrl: 'http://127.0.0.1:1', model: 'gpt-x', apiKey: 'org-key' });
  const eDown = await refused(() => llm.chat(orgId, [{ role: 'user', content: 'hi' }], { timeoutMs: 1500 }));
  chk('AI: an unreachable endpoint says so, as before', /not reachable/.test(msgOf(eDown)), msgOf(eDown));
  await llm.saveOrgConfig(orgId, { baseUrl: '', model: '', apiKey: '' });

  // the PLATFORM's provider: the phrase, never the code; the log gets the code
  await llm.savePlatformConfig({ baseUrl: `${base}/s401`, model: 'gpt-x', apiKey: 'platform-key' });
  const { value: eP, lines } = await capturingLog(() => refused(() => llm.chat(orgId, [{ role: 'user', content: 'hi' }])));
  chk('AI platform 401: the tenant gets status + phrase, and NO code',
    msgOf(eP) === 'LLM provider answered 401: the provider refused the key', msgOf(eP));
  chk('AI platform: the server log carries status and code', lines.some((l) => /401/.test(l) && /invalid_api_key/.test(l)), lines.join(' | '));
  chk('AI platform: …and never the body (the masked key, the prose)',
    lines.length > 0 && lines.every((l) => leaked(l).length === 0), lines.join(' | '));
  await llm.savePlatformConfig({ baseUrl: '', model: '', apiKey: '' });
}

// ── 3. the speech endpoint: the same function, its own label ────────────────
async function voiceChecks(orgId, base) {
  const voice = require('./src/voice');
  const say = async (scenario) => {
    await voice.saveOrgConfig(orgId, { baseUrl: `${base}/${scenario}`, model: 'whisper-x', apiKey: 'org-key' });
    return refused(() => voice.transcribe(orgId, voice.testWav(), 'audio/wav', { timeoutMs: 1500 }));
  };
  await voice.saveOrgConfig(orgId, { baseUrl: `${base}/ok`, model: 'whisper-x', apiKey: 'org-key' });
  chk('voice: the org endpoint transcribes through the guarded path',
    await voice.transcribe(orgId, voice.testWav(), 'audio/wav') === 'hello');
  const e401 = await say('s401');
  chk('voice 401: status, phrase and code — what the Bridge transcription route hands every member',
    msgOf(e401) === 'voice endpoint answered 401: the provider refused the key (invalid_api_key)', msgOf(e401));
  const e500 = await say('s500');
  chk('voice 500 (HTML): the phrase, no page', msgOf(e500) === 'voice endpoint answered 500: the provider had an error', msgOf(e500));
  await voice.saveOrgConfig(orgId, { baseUrl: '', model: '', apiKey: '' });
}

// ── the fixed-host providers, stubbed on global.fetch for their hosts only ──
const fixed = {};   // host -> [status, body]
const fetchSeen = [];
function stubFetch() {
  const real = global.fetch;
  global.fetch = async (url, opts) => {
    const u = new URL(String(url));
    const answer = fixed[u.hostname];
    if (!answer) return real(url, opts);
    fetchSeen.push(u.hostname);
    const [status, body] = answer;
    return new Response(typeof body === 'string' ? body : JSON.stringify(body),
      { status, headers: { 'content-type': typeof body === 'string' ? 'text/html' : 'application/json' } });
  };
}

// ── 4. telephony: Twilio and Vonage ─────────────────────────────────────────
async function telephonyChecks(orgId) {
  const tel = require('./src/lib/telephony');
  await tel.save(orgId, { provider: 'twilio', account: 'AC123', secret: 's3cret', from: '+15550001111' });
  fixed['api.twilio.com'] = [400, { code: 21211, message: "The 'To' number +4915112345678 is not a valid phone number.", more_info: 'https://www.twilio.com/docs/errors/21211', status: 400 }];
  const eT = await refused(() => tel.sendSms(orgId, '+4915112345678', 'hi'));
  chk('twilio 400: the provider was asked', fetchSeen.includes('api.twilio.com'));
  chk('twilio 400: status, phrase and Twilio\'s code 21211',
    msgOf(eT) === 'twilio answered 400: the provider rejected the request (21211)', msgOf(eT));
  chk('twilio: the refused phone number is not quoted into the notification log', leaked(msgOf(eT)).length === 0, msgOf(eT));
  fixed['api.twilio.com'] = [401, { code: 20003, message: 'Authenticate', status: 401 }];
  const eTc = await refused(() => tel.placeCall(orgId, '+4915112345678', { token: 't', text: 'hi' }));
  chk('twilio call 401: "refused the key" (20003)', msgOf(eTc) === 'twilio answered 401: the provider refused the key (20003)', msgOf(eTc));

  await tel.save(orgId, { provider: 'vonage', account: 'abcd1234', secret: 's3cret', from: '+15550001111' });
  fixed['rest.nexmo.com'] = [200, { 'message-count': '1', messages: [{ status: '4', 'error-text': 'Bad Credentials for key abcd1234' }] }];
  const eV = await refused(() => tel.sendSms(orgId, '+4915112345678', 'hi'));
  chk('vonage SMS: a 200 with a refused message is a failure carrying its status code',
    msgOf(eV) === 'vonage rejected the message (status 4)', msgOf(eV));
  chk('vonage SMS: the error-text (which names the key) is not', leaked(msgOf(eV)).length === 0, msgOf(eV));
  fixed['api.nexmo.com'] = [401, { type: 'https://developer.nexmo.com/api-errors#unauthorized', title: 'Unauthorized', detail: 'You did not provide correct credentials.' }];
  const eVc = await refused(() => tel.placeCall(orgId, '+4915112345678', { token: 't', text: 'hi' }));
  chk('vonage call 401: the phrase; a URL-shaped `type` is no code',
    msgOf(eVc) === 'vonage answered 401: the provider refused the key', msgOf(eVc));
  await tel.save(orgId, { provider: '' });
}

// ── 5. Telegram and Pushover, through the real channel dispatch ─────────────
async function chatChannelChecks(orgId) {
  const { setOrgSetting } = require('./src/db');
  const alerts = require('./src/engine/alerts');
  await setOrgSetting(orgId, 'telegram_bot_token', '123:tok');
  fixed['api.telegram.org'] = [403, { ok: false, error_code: 403, description: 'Forbidden: bot was blocked by the user <b>x</b>' }];
  const eTg = await refused(() => alerts.sendVia('telegram', '4242', { title: 't', text: 'x', orgId }));
  chk('telegram 403: "the bot may not post to this chat"',
    msgOf(eTg) === 'telegram answered 403: the bot may not post to this chat', msgOf(eTg));
  chk('telegram: the description (prose, markup) is not relayed', leaked(msgOf(eTg)).length === 0, msgOf(eTg));
  fixed['api.telegram.org'] = [401, { ok: false, error_code: 401, description: 'Unauthorized' }];
  const eTg401 = await refused(() => alerts.sendVia('telegram', '4242', { title: 't', text: 'x', orgId }));
  chk('telegram 401: "refused the bot token"', msgOf(eTg401) === 'telegram answered 401: the provider refused the bot token', msgOf(eTg401));

  await setOrgSetting(orgId, 'pushover_token', 'apptok');
  fixed['api.pushover.net'] = [400, { user: 'invalid', errors: ['user identifier is not a valid user, group, or subscribed user key, see https://pushover.net/api#identifiers'], status: 0, request: '5042853c-402d-4a18-abcb-168734a801de' }];
  const ePo = await refused(() => alerts.sendVia('pushover', 'ukey', { title: 't', text: 'x', orgId }));
  chk('pushover 400: the refused FIELD is the code (user:invalid)',
    msgOf(ePo) === 'pushover answered 400: the provider rejected the request (user:invalid)', msgOf(ePo));
  chk('pushover: the error prose and the request id are not relayed', leaked(msgOf(ePo)).length === 0, msgOf(ePo));
}

// ── 6. Web Push: the push service is a host the subscription names ─────────
async function webPushChecks() {
  const lib = require('web-push');
  const wp = require('./src/lib/webpush');
  const realSend = lib.sendNotification;
  const sub = { endpoint: 'https://127.0.0.1/push/abcdef', keys: { p256dh: 'x', auth: 'y' } };
  const fail = (err) => { lib.sendNotification = async () => { throw err; }; };
  fail(Object.assign(new Error('Received unexpected response code'), { statusCode: 403,
    body: '<html><body>VAPID credentials do not match the subscription. key=BAbc123 lorem</body></html>' }));
  const e403 = await refused(() => wp.send(sub, { title: 't', body: 'b', url: 'https://x.test' }));
  chk('push 403 (HTML body): status and phrase only',
    msgOf(e403) === 'push service answered 403: the provider refused the key', msgOf(e403));
  chk('push: the service\'s page is not in the notification log', leaked(msgOf(e403)).length === 0, msgOf(e403));
  fail(Object.assign(new Error('Received unexpected response code'), { statusCode: 413,
    body: JSON.stringify({ code: 413, errno: 104, error: 'Payload Too Large', message: 'lorem' }) }));
  const e413 = await refused(() => wp.send(sub, { title: 't', body: 'b', url: 'https://x.test' }));
  chk('push 413 (Mozilla JSON): the status-echoing code is skipped, the prose "error" is no code',
    msgOf(e413) === 'push service answered 413: the provider rejected the request', msgOf(e413));
  fail(Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:443'), { code: 'ECONNREFUSED' }));
  const eNet = await refused(() => wp.send(sub, { title: 't', body: 'b', url: 'https://x.test' }));
  chk('push: a send that got no answer says what failed', msgOf(eNet) === 'push failed: ECONNREFUSED', msgOf(eNet));
  lib.sendNotification = realSend;
}

// ── 7. Stripe: the PLATFORM's account, read by a tenant admin ───────────────
async function stripeChecks() {
  let billing;
  try { billing = require('./src/ee/billing'); } catch {
    console.log('!! src/ee/billing.js is not in this build (community) — the Stripe section did not run');
    return;
  }
  require('./src/config').stripe.secretKey = 'sk_test_harness';
  fixed['api.stripe.com'] = [400, { error: { code: 'resource_missing', message: "No such customer: 'cus_PLATFORM_123'; a similar object exists in live mode, but a test mode key was used to make this request.", param: 'customer', type: 'invalid_request_error' } }];
  const { value: e, lines } = await capturingLog(() => refused(() => billing.createPortal({ stripe_customer_id: 'cus_PLATFORM_123' }, 'https://x.test')));
  chk('stripe 400: the tenant admin gets status + phrase, no code',
    msgOf(e) === 'payment provider answered 400: the provider rejected the request', msgOf(e));
  chk('stripe: our customer id and Stripe\'s prose are not in the answer', leaked(msgOf(e)).length === 0, msgOf(e));
  chk('stripe: the operator\'s log has the code (resource_missing) and not the prose',
    lines.some((l) => /resource_missing/.test(l)) && lines.every((l) => leaked(l).length === 0), lines.join(' | '));
  fixed['api.stripe.com'] = [401, { error: { message: 'Invalid API Key provided: sk_test_****ness', type: 'invalid_request_error' } }];
  const e401 = await refused(() => billing.createPortal({ stripe_customer_id: 'cus_x' }, 'https://x.test'));
  chk('stripe 401: "billing is misconfigured on this server", not the masked key',
    msgOf(e401) === 'payment provider answered 401: billing is misconfigured on this server', msgOf(e401));
  require('./src/config').stripe.secretKey = null;
}

// ── 8. a vendor feed: V8 quotes the input in a JSON.parse error ─────────────
// "Unexpected token '<', \"<html><bod\"... is not valid JSON" — a few characters
// of a page the tenant pointed us at, landing in the vendor's error column.
function vendorFeedChecks() {
  const feeds = require('./src/engine/vendor-feeds');
  const e = (() => { try { feeds.parse('statuspage', '<html><body>nginx 10.0.0.12</body></html>'); return null; } catch (x) { return x; } })();
  chk('vendor feed: an HTML page where JSON was expected says so in our words',
    msgOf(e) === 'feed is not valid JSON', msgOf(e));
  chk('vendor feed: …and quotes none of the page', leaked(msgOf(e)).length === 0, msgOf(e));
  const own = (() => { try { feeds.parse('statuspage', '{"page":{}}'); return null; } catch (x) { return x; } })();
  chk('vendor feed: the parser\'s own fixed refusals still pass through',
    msgOf(own) === 'not a statuspage summary', msgOf(own));
}

async function main() {
  helperChecks();
  vendorFeedChecks();
  await require('./src/db').init();
  await require('./src/engine/seed').seed({ log: () => {} });
  const q = require('./src/db/shim');
  const org = await q.prepare('SELECT id FROM organizations ORDER BY created_at LIMIT 1').get();
  const srv = await startStub();
  const base = `http://127.0.0.1:${srv.address().port}`;
  stubFetch();
  try {
    await llmChecks(org.id, base);
    await voiceChecks(org.id, base);
    await telephonyChecks(org.id);
    await chatChannelChecks(org.id);
    await webPushChecks();
    await stripeChecks();
  } finally {
    srv.closeAllConnections();
    await new Promise((r) => srv.close(r));
  }
  report();
}

main().catch(die);
