# OpsCat API

**Machine-readable contract:** `GET /openapi.json`, rendered at `GET /docs`, and
available to agents as the MCP resource `opscat://openapi`. It is generated from
the zod schemas that validate the traffic, so it describes what the server
enforces — see `docs/API-CONTRACT.md`. Routes not yet migrated are absent from it
rather than guessed at; this file remains the narrative (auth model, tenancy,
conventions) and the endpoint list for the surfaces still to come.

`/v1` and `/api` are migrated, so their request and response SHAPES are no longer
written here — repeating them would be the second description this repo is busy
removing. What stays is what a schema cannot carry: why a call answers 409, what
the pipeline does with a line, what a channel's `recipients` actually mean.

Two surfaces:

- **`/api/*`** — session-authenticated UI API (cookie `opscat_sid`; state-changing requests
  need header `X-OpsCat-CSRF` with the token from login). Roles: `admin > cto > lead > analyst`.
- **`/v1/*`** — open machine surface, authenticated per request with API keys
  (`Authorization: Bearer ock_…`, also accepted: `X-Api-Key` header or `?key=` query),
  agent tokens (`oca_…`) or sensor keys (`ocs_…`; keys issued before 2026-08 begin
  `ocp_` and stay valid — nothing authenticates on the prefix). Keys are created in the UI (Settings)
  and shown exactly once.

Public (no auth): `GET /api/health`, `GET /api/version`, `GET /api/status` (JSON),
`GET /status` (HTML status page — per-organization in the EE: `/status/:slug`), and
`GET /api/plans` (edition, public plan matrix, auth options for the login/pricing UI).

**Build identity.** `GET /api/version` answers which code is running, and `/api/health`
carries the same block next to its liveness fields — one request answers both, which is
what the container's `HEALTHCHECK` and the deploy check need:

```json
{ "service": "opscat", "version": "2.0.0", "edition": "cloud",
  "commit": "1bcda1e", "builtAt": "2026-08-16T23:00:20Z",
  "startedAt": "2026-08-16T23:00:31.402Z", "ts": 1786921283044 }
```

`commit` is stamped into the image at build time (`build-info.json`, written by the
Dockerfile from the `OPSCAT_COMMIT` build arg); a development checkout answers with its
own `git HEAD`, and a build that was given neither answers `"unknown"` rather than
guessing. `builtAt` is when the image was built (`null` in a checkout — nothing was),
`startedAt` when this process started: a deploy has landed when `commit` matches AND
`startedAt` moved. Unauthenticated on purpose — the question "which commit is live" has
to be answerable from outside the host, and a short commit id opens no door on a private
repository. See `docs/ARCHITECTURE.md` § Build identity.

**Token auth for the operations API.** `/api/events`, `/api/cases`, `/api/incidents`,
`/api/synthetics/*`, `/api/vendors/*` and the rest of the operations surface accept
`Authorization: Bearer` as well as a browser session, so scripts and cron jobs need
neither a cookie nor an MCP client. Two credentials resolve: an **MCP access token**
(acts as its user with their membership role; `read` scope for GET, `write` for
mutations) or an **API key with the `api` scope** (acts with the key's own `role`, which
can never exceed the role of whoever created it). No CSRF header is required for Bearer —
CSRF protects cookie auth. Account, API-key, billing, organization and super-admin
endpoints stay **session-only**: a credential that can mint another credential is a
privilege-escalation path.

**`GET /api/me`** → `{user:{id,name,email,color}, org:{id,name}, role, auth:'session'|'oauth'|'apikey', scopes[]|null, orgs:[{id,name,role,avatar}]}`
— the first call for a client that is not the web UI (the mobile app). `/api/auth/me` and
`/api/auth/orgs` stay session-only; this answers the same two questions for a Bearer caller.
`orgs` is what THIS credential can act in right now: for an OAuth token, its grant
intersected with the current memberships.

**`X-OpsCat-Org: <org id>`** — an OAuth token acts in its primary organization unless this
header names another one its grant covers. An organization outside the grant, or one the
person has left, is a **403** — never a silent answer from the primary org. API keys
ignore the header (a key belongs to one org).

**MCP server** (`POST/GET/DELETE /mcp`, Streamable HTTP, MCP revision 2025-11-25).
Authenticated with an OAuth 2.1 Bearer token; the authorization server lives on the same
origin (`/oauth/register` RFC 7591 · `/oauth/authorize` PKCE S256 only · `/oauth/token` ·
`/oauth/revoke` RFC 7009), with discovery at `/.well-known/oauth-authorization-server`
(RFC 8414) and `/.well-known/oauth-protected-resource[/mcp]` (RFC 9728, both forms).
The consent screen carries **organization checkboxes** (migration 037): a connection
covers a SET of organizations — all pre-ticked, plus an opt-in for the ones joined later
(`org_scope` `list`|`all`). That opt-in starts ticked for the OpsCat app (redirect
`opscat://auth`) and for nobody else, and an organization the person unticks wins over it:
the grant is then the ticked list. A connection covering one organization is unchanged and takes
no org argument; covering several, **every tool takes a required `organization`** (the
name — `opscat_list_organizations` reports the valid ones) and there is no default: a call
naming none is refused rather than answered for whichever org sorts first. The stored set
is an upper bound only — it is intersected with `memberships` on every request, so leaving
an organization removes it from a live connection without touching the other ones, and the
role is re-checked per call against the organization that call resolved to. Roles are
read from `memberships` per request, never cached in the token. 21 tools (11 read, 10 write) — including `opscat_who_is_oncall`, which names any schedule that resolves to NOBODY separately in `gaps` so an agent does not have to notice a null in a list, plus `opscat_list_alerts` and `opscat_ack_alert` — each annotated and carrying an `outputSchema`; a read-only
credential never sees the write tools. Two resources (`opscat://org/<id>/status`,
`.../incidents/open`). Destructive calls confirm via elicitation. Per-user connections
are listed and revoked at `GET/DELETE /api/admin/connections`. Tool reference:
`/mcp/llms.txt`. See `docs/MCP-PLAN.md`.

**Machine-readable status page.** Append `.json` to any status page URL — `/status.json`,
`/status/:slug.json` — and get the exact payload the page renders. The URL already
identifies the organization, so there is no slug parameter to pass; the page links its own
JSON in the footer. `/summary.json` is the origin-level alias for a single-org instance or
a status page on its own domain, and is the shape OpsCat's own vendor detector probes for
(`engine/vendor-feeds.js`), so an OpsCat status page is auto-detectable by OpsCat.
`GET /api/status[?org=slug]` remains as an alias. All forms 404 with
`{"error":"not published"}` when the org is unknown or its page is unpublished.

**Multi-tenancy:** API keys, agent tokens and probe keys are each bound to one
organization; all queries are scoped to it. A **user** may belong to several
organizations (`memberships`, one role per org) and — in the **EE** — switches
the org their session acts in via `POST /api/auth/switch-org` (default: their home org).
Super-admins may target any org with `?org=<id>` or the `X-OpsCat-Org` header.

## Auth

| Method & path | Body | Notes |
|---|---|---|
| POST `/api/auth/login` | `{email, password}` | → `{user, csrf}`; sets session cookie. An account with **no password** (link-invited, a signup, or reset by an admin) is refused here whatever is sent. `403 your account is awaiting approval` after a CORRECT password when every organization the account belongs to is still `pending` — said only to somebody who has just proven the password, so it reveals nothing about which addresses exist |
| POST `/api/auth/magic-link` | `{email}` | always `{ok:true}`; sends sign-in link via the configured transport. `GET /api/plans` → `auth.mail` says whether there is one — the login screen hides the tab without it |
| POST `/api/auth/magic-login` | `{token}` | consumes a sign-in, activation **or join** token → `{user, csrf, invited, joined?}`. `invited:true` marks an activation (7-day invite token), so the app offers "set a password" once. A **join** token (an existing account invited into an organization) creates the membership here, opens the session in that organization and answers `joined: "<organization name>"`; `403 this invitation is no longer valid` when the organization is gone, suspended or pending, `402` when it has no free seat — both BEFORE the link is spent, so it works once there is room |
| POST `/api/auth/change-password` | `{currentPassword?, newPassword}` | min 12 chars; `currentPassword` not required while a forced change (`mustChangePassword`) is pending, nor on an account that has none yet (`hasPassword:false`) |
| GET `/api/auth/me` | — | current user + csrf (role reflects the active org) |
| GET `/api/auth/orgs` | — | the caller's orgs → `{activeOrgId, orgs:[{orgId,name,slug,plan,role,onboardingDone,pending}]}`. `pending:true` = the organization is waiting for a platform operator's approval and cannot be entered |
| POST `/api/auth/switch-org` | `{orgId}` | **cloud only** — set the session's active org (caller must be a member). `403` for an organization that is `pending` or `suspended` (super-admins excepted) |
| POST `/api/auth/logout` | — | |
| POST `/api/auth/signup` | `{name, email, orgName?}` | EE + signups open + a mail transport (otherwise `403`). **Always `202 {ok:true, pending}` and never a session** — see *Signup approval* below. `503` while the approval queue is full |
| GET `/api/auth/github` | — | GitHub login (community feature); `…/github/callback` completes — requires a verified GitHub e-mail |
| GET `/api/auth/google` | — | Google login (cloud); `…/google/callback` completes the flow |
| GET `/api/auth/microsoft` | — | Microsoft / Entra ID login (cloud); `…/microsoft/callback` completes the flow |

Each social route 404s until its client id/secret env vars are set; `/api/plans`
reports which providers are active. In the CE social login signs in
existing users only — self-service signup for unknown e-mails is cloud-edition.
A verified social login retires a pending admin-issued temporary password: the
account adopts the provider, `mustChangePassword` is cleared and password login
stays disabled until an admin issues a new reset.

**Signup approval (cloud, `OPSCAT_SIGNUP_APPROVAL`, default on).** A self-service
signup creates the organization in status **`pending`** and hands over nothing: no
session, no password (the form has no password field), no token, no mail to the
address. Platform super-admins are mailed a link to the organization in the console.
Until one of them approves it:

- `POST /api/auth/signup` answers `202 {ok:true, pending:true}` for EVERY well-formed
  address — a new one, one that is already pending, one that already has an account
  (that owner gets a "you already have an account" mail instead). There is no `409` to
  enumerate addresses with.
- A social signup (Google / Microsoft) lands on `/app/login?notice=pending` without a
  cookie; a later sign-in attempt with that provider lands on `?error=pending`.
- `POST /api/auth/magic-link` answers `{ok:true}` as always and sends nothing;
  `POST /api/auth/magic-login` and a Bearer token answer `403`.
- `requireSession` refuses any session in a non-`active` organization with
  `403 organization pending approval` — the backstop for a session that should not
  exist. A member of several organizations is moved into one that IS usable instead of
  being refused.

On approval (`POST /api/superadmin/orgs/:id/approve`) a password-less owner is mailed a
single-use **activation link** (7 days) — which is also the first proof that the
address is theirs; a social owner is mailed "sign in with <provider>". With approval
switched off (`OPSCAT_SIGNUP_APPROVAL=0`) the organization is `active` at once, and
the owner still gets in only through that mailed link.

**Allowances and refusals a client should expect.** Everything below is per
organization unless it says otherwise; a `429` carries an `error` string saying which
allowance it was. The daily ones reset at 00:00 UTC and survive a restart (written
behind to the database every minute and on shutdown); the per-minute ones start over
with the process. The community edition applies the rate limits but none of the plan
allowances.

| Where | Answer | When |
|---|---|---|
| `/v1/ingest/events`, the webhook and Sentry receivers | `429` | `ingestEventsPerDay` of the plan is spent (5,000 / 50,000 / 500,000 / unlimited) |
| every `/v1/*` credential (API key, agent token, probe key, heartbeat, collector) | `403 organization not available` | the organization is suspended or pending |
| alert e-mail, status-page confirm and notification mail | not sent; the notification log says `daily e-mail allowance reached` | `mailsPerDay` recipients of the plan are spent (100 / 1,000 / 5,000 / 25,000); a batch that does not fit is refused whole |
| `POST /api/synthetics/run` | `429` | more than 4 a minute |
| `POST /api/reputation/assets/:id/run`, `POST /api/reputation/discover` | `429 too many lookups` | more than 10 a minute, shared between both; a private or reserved address is `400` (skipped with a reason in a bulk add) |
| `POST /api/admin/ai/test`, `POST /api/admin/voice/test` | `429` | more than 6 a minute |
| `/api/oncall/me/*` | `403` for an API key | personal settings need a signed-in person; a verification code is sent at most once a minute, and verifying a phone needs the plan that includes the channel (`402`) |
| `POST /api/incidents`, `POST /api/cases/:id/promote` | `400 assignee must be a member of this organization` | `assigneeId` names somebody else |
| `POST /api/admin/status-pages/:id/domain` | `409 {error, record}` | another organization holds an UNVERIFIED claim on the domain: publish the returned TXT record and call again to take it over. A verified domain is `already in use` |
| a status page on a custom domain or slug | `404` | its organization is suspended or pending |
| Bridge: breakouts, transcription | `409` at 20 breakouts per room; `429` past the transcription rate, or past the daily allowance on the platform's speech key (bring your own key to continue) |
| `/api/room` audio chunk | `413` | larger than 1 MB |
| `POST /oauth/register` (MCP) | `400` | more than 10 redirect URIs, one longer than 500 characters, or a browser-executable scheme |
| `PATCH/POST /api/syslog/endpoints` with a tunnel peer key | `409` | the key is already registered (`peer_pubkey` is unique, migration 045) |
| `POST /v1/tunnel/logs` (gateway) | `404` | the batch names an `endpointId` that no longer holds the source address — the gateway drops it instead of attributing it to the next holder |
| `POST /api/oncall/me/methods/:id/verify/confirm` | `400 this code was sent for another organization` | the code was requested in another organization; no try is spent. `409` only when THIS organization already verified the number |
| `POST/PATCH /api/synthetics/checks` | `400 a managed Sensor Agent may not probe a private address` | the check is pinned to a managed Sensor Agent and its target is a private literal |
| `POST /oauth/token` (`refresh_token`) | `400 invalid_grant`, the whole grant revoked | a refresh token that was already rotated is presented again — except within 60 s while its successors are unused, where it rotates again (audited `mcp.refresh_reuse`) |
| a provider's refusal (AI, speech, SMS/voice, Telegram, Pushover, Web Push, billing) | a fixed phrase plus the provider's machine code | never the provider's response body |
| a classifier rule | switched to draft, audited | it could not finish one line in 25 ms during ingest |

**Organizations (multi-org, cloud):** `POST /api/orgs {orgName}` lets a signed-in user
spin up an additional organization (they become its admin) and switches the session into
it — gated by the current org's plan carrying the `multi_org` feature (on every plan by
default; see `plans.js`). With signup approval on, a further organization is a further
signup: it is created `pending`, the answer carries `pending:true`, the session stays
where it is and the platform operators are mailed. A super-admin's own organizations
need nobody's approval. Adding an existing account to an org, or removing a member, is
done through the admin users API below.

## Ingest (`/v1`, API key scope `ingest`)

`/v1/ingest/{logs,events,webhook}`, `/v1/integrations/sentry` and
`/v1/otlp/v1/{logs,traces,metrics}` — **shapes and limits are in
`/openapi.json`**, generated from the schemas that validate them.

Two things the spec cannot tell you: point a Sentry webhook at
`…/integrations/sentry?key=ock_…` (the key rides in the query because Sentry
sends no headers you control), and OTLP metrics are accepted with a
`partialSuccess` and not stored yet.

Log lines run through the classifier pipeline (see `server/src/engine/pipeline.js`): lines
scoring ≥20 aggregate into events (dedupe on name+device+target), ≥60 auto-open a case.
Custom classifier rules are per-organization (Pipeline page / `/api/admin/pipeline/classifiers`)
and are evaluated before the built-ins. On the cloud edition, log-line endpoints additionally
enforce the plan's `ingestLinesPerDay` limit and answer `429` once the day's allowance is spent.

## Agent enrollment (`/v1`, API key scope `enroll`)

For provisioning systems: register the Host Agent of a server before it boots, so
monitoring is on from the first minute.

- `POST /v1/agents/enroll` `{name, group?, logs?}` → `{id, name, token, reissued, installCommand}`.
  Creates ONE agent record in the key's organization. `token` (`oca_…`) is returned
  once; only its hash is stored. `installCommand` is the one-liner for the target host
  (root, Node >= 18); `logs:false` leaves `--logs` out of it. One record is one host —
  call it once per server and name the agent after the server.
- `409` when the name belongs to an agent that has ever reported. It is **never
  re-issued**: a route that rotated a live agent's token would let a leaked enroll key
  silence a monitored host. Pick a new name, or delete the old record in the UI first.
- A record of that name that has **never reported** gets a fresh token instead
  (`reissued: true`, same `id`; the previous token stops working). That is the retry
  path: a cloud provider refusing the order after the agent was enrolled leaves exactly
  such a record.
- `402` when the plan's `agents` allowance is used up, `400` for a missing/over-long
  name, `403` for a key without the `enroll` scope.

The key is an ordinary API key (`POST /api/admin/apikeys` with `scopes:['enroll']`, or
Settings → API keys) and counts against the API-key allowance. The scope does exactly
this one thing: it is refused on `/v1/ingest/*` and on the whole `/api` surface, it
cannot read anything, and it cannot change or delete an existing agent. This is the
only route where an API key may mint a credential — see the comment above the route in
`server/src/routes/ingest.js` for why that is acceptable here.

```sh
curl -fsS https://opscat.example/v1/agents/enroll \
  -H "Authorization: Bearer $OPSCAT_ENROLL_KEY" -H 'Content-Type: application/json' \
  -d '{"name":"web-01"}'
```

## Approvals (`/v1`, API key scope `approvals`; `/api/approvals`, session)

A pipeline asks whether ONE commit may go out; named people answer on their phone with
Face ID. The answer is an Ed25519 signature by a key made on the phone — the server holds
only the public half, so the web UI can show a request but nobody can answer one without
the phone that holds the key.

- `POST /v1/approvals` `{title, repo, commit, ref?, description?, required?, approvers?, ttlMinutes?}`
  → `201 {id, status:'pending', required, approverCount, digest, expiresAt, …}`.
  `commit` is the FULL SHA (40 or 64 hex). `approvers` are member e-mail addresses; left
  out, they are the organization's admins, CTOs and leads. `required` (default 1) is
  1..number of approvers. `ttlMinutes` 5..1440, default 60. The approvers' phones are
  notified. `400` for a bad field, `429` when one key asks too often.
- `GET /v1/approvals/:id` → `{status, approvals, denials, required, …}`. Poll until `status` is
  no longer `pending`: `approved` (x of y said yes), `denied` (one no is enough — a veto),
  `expired`, or `canceled`.
- `POST /v1/approvals/:id/cancel` → withdraws a pending request (`409` once decided).
- `GET /api/approvals?status=pending|all`, `GET /api/approvals/:id` — what a person sees,
  with `canAnswer` and the votes so far.
- `POST /api/approvals/keys` `{publicKey, label}` (32-byte Ed25519 public key, base64url),
  `GET /api/approvals/keys`, `DELETE /api/approvals/keys/:id` (a lost phone).
- Registering a key and answering need an **OAuth grant with the `approve` scope** — the
  OpsCat app asks for it and the consent screen names it. Whoever may register a key may
  answer in that person's name, so a browser session can read requests but not sign
  (`403`), an API key gets nothing on `/api/approvals`, and a client that registers without
  naming scopes is not given `approve` (it is not advertised in `scopes_supported` either).
- `POST /api/approvals/:id/answer` `{decision:'approve'|'deny', keyId, signedAt, signature}`.
  The signature covers `opscat-approval/1 \n origin \n requestId \n digest \n decision \n signedAt`;
  the digest is sha256 over the request's shown fields (`server/src/lib/approvals.js`).
  `400` for a wrong key, a bad signature or a `signedAt` more than five minutes off, `403`
  for somebody who is not an approver, `409` once answered or decided.

```sh
# In a deploy job: ask, then wait for the answer.
ID=$(curl -fsS https://opscat.example/v1/approvals -H "Authorization: Bearer $OPSCAT_APPROVALS_KEY" \
  -H 'Content-Type: application/json' \
  -d "{\"title\":\"Deploy api\",\"repo\":\"$GITHUB_REPOSITORY\",\"ref\":\"$GITHUB_REF_NAME\",\"commit\":\"$GITHUB_SHA\",\"required\":2}" | jq -r .id)
while :; do
  S=$(curl -fsS https://opscat.example/v1/approvals/$ID -H "Authorization: Bearer $OPSCAT_APPROVALS_KEY" | jq -r .status)
  [ "$S" = pending ] || break; sleep 10
done
[ "$S" = approved ] || { echo "deploy not approved: $S"; exit 1; }
```

## Syslog collectors (`/v1`, API key scope `collector`)

A collector runs in the customer's network, receives syslog and ships it here.
Its key is minted by `POST /api/syslog/endpoints` and carries the `collector`
scope only — it is refused on `/v1/ingest/*`. Full write-up: `docs/SYSLOG.md`.

The **managed** endpoint (`syslog.<domain>:6514`, RFC 5424 over TLS) uses the
same key on the same two paths: our gateway reads the tenant's key out of each
message's structured data (`[opscat@<PEN> token="ocl_…"]`) and forwards the
group under that key, so it holds no credential of its own and adds no API. The
endpoint's `mode` (`collector` | `managed`) decides only which configuration
`POST /api/syslog/endpoints` and `.../config` render.

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/collector/config` | endpoint name, device prefix, enabled flag, batch cap |
| POST | `/v1/collector/logs` | `{logs:[{device,line,sev,ts,meta}]}`, max 500 per batch |

Lines run through the same pipeline as `/v1/ingest/logs`: classified,
deduplicated, counted against the same daily allowance. A disabled endpoint is
refused with 403 and nothing is written.

Endpoint administration (`/api/syslog/endpoints`, session, lead+) is listed in
`docs/SYSLOG.md` § API, including `GET .../:id/throughput` — lines per UTC day
for one endpoint, read from the `logs.source` every line already carries.

Syslog endpoints also appear in `GET /api/assets` as `kind: 'syslog'`, with an
id, so a row opens the endpoint's own flyout. The derived `log-source` rows
beside them name the endpoint each device arrived through.

## Agents (`/v1`, agent token)

Install files are served unauthenticated under `/agent/` (`install.sh`,
`opscat-agent.js`, `opscat-agent.service`), enabling the copy-paste install
one-liner shown in onboarding and Settings → Agents & SNMP:
`curl -fsSL https://<host>/agent/install.sh | sudo OPSCAT_URL=… OPSCAT_AGENT_TOKEN=oca_… sh`

`/v1/agents/{heartbeat,containers,metrics,logs}` are in the spec. What it does
not say: the container snapshot is minute-bucketed, and a container that was
running in the previous snapshot and is now missing or stopped raises a
`container_down` event.

`GET /v1/agents/update` is deliberately **not** in the spec — it serves the
bundled agent JavaScript, not JSON, so a response schema for it would be a
fiction. It carries an `X-Agent-Version` header; an agent with auto-update on
replaces itself and lets systemd restart it.

## Remote probes (`/v1`, probe key)

`GET /v1/synthetics/checks` (the work list) and `POST /v1/synthetics/report` are
in the spec. The rule behind them: a result for a check this location is not
allowed to run is skipped **silently** rather than rejected, so a stale probe
config cannot fail a whole batch. For a **managed** Sensor Agent the work list
carries `X-OpsCat-Probe-Scope: public-only` (a header, because the body is a bare
array that deployed agents parse as one), withholds every check whose target is a
private literal — recording one failed result per interval with the reason
instead — and a result for such a target from a managed node is dropped.

## UI API (`/api`, session)

Every route here except the SSE stream is in `/openapi.json` with its request and
response schema. What follows is the reasoning behind them.

- `GET /api/stream` — SSE, so it is deliberately **not** in the spec: the
  registrar describes one JSON body per request, and a stream is not that.
  Events: `log` `{ts,device,line,sev}`, `event` (event object).
- `GET /api/events/:id` — the `timeline` is oldest first and answers who did what
  to this event; `user: null` means the platform acted, not a person. The first
  entry is always `detected`, DERIVED from `firstSeen` rather than recorded, so
  events predating the table still have a history — and it carries no `detail`
  on purpose: `severity` is the CURRENT value, and a derived line must not state
  as fact something a later downgrade made true. Actions: `detected`, `assign`,
  `downgrade` (`"92 → 67"`), `finish`, `note` (the note body), `case_status`,
  `root_cause`.
- `POST /api/events/:id/action` — appends one `timeline` entry per accepted call.
  **409** when the action would change nothing: already finished, already
  assigned to that user, severity already at the floor (10). The UI disables the
  matching button; this is the same rule enforced server-side.
- `PATCH /api/cases/:id` — each field that actually CHANGED appends an entry to
  the event's timeline (a re-save of an untouched form records nothing), so a
  note written here and one written in the slide-over land in the same history.
  `note` is a single column — it holds the latest note; the timeline holds all of
  them, with their authors.
- `GET /api/logs` — `from`/`to` are an ABSOLUTE window in ms and take precedence
  over `hours`. That is what a link from elsewhere needs: Scout's "the lines
  behind this template" and the throughput chart's "the lines under the span I
  dragged over" both name a fixed span, and re-deriving it as "hours ago" goes
  stale in an open tab. `hours` still caps at 720.
- **Starter rules** (`lib/starter-rules.js`): on the hosted service every organization is given twelve e-mail rules once — at creation, at the first boot for the ones that existed before, or when a suspended one is reactivated — addressed to its longest-standing admin: `agent_offline`, `synthetic_check_failed`, `heartbeat_missed`, `snmp_unreachable`, `container_down`, `out_of_memory` (repeat after 6 h), `host_disk_high`, `host_disk_filling`, `host_disk_readonly`, `host_disk_missing`, `tls_cert_expiring` and `host_port_exposed` from severity 80 (repeat after 24 h). An event the organization already has a rule for is skipped. They are ordinary rules afterwards: one that is edited, disabled or deleted stays that way
- `/api/rules` (lead+ to modify) — `recipients` means something different per
  channel: email addresses, webhook/Slack/Discord/ntfy URLs, Telegram chat ids,
  Pushover user keys. Telegram and Pushover additionally need
  `telegram_bot_token`/`pushover_token` in settings.
- `/api/maintenance` (lead+ to modify) — while a window is active all alert
  dispatch for the org is suppressed. Events still record; the notification log
  shows `suppressed: maintenance window "…"`.
- `/api/heartbeats` (lead+ to modify) — POST returns `pingUrl` once, because only
  the token hash is stored. Public ping: `GET|POST /v1/heartbeat/:token` (no
  other auth); silence past interval+grace raises a `heartbeat_missed` event.
- `/api/incidents` (lead+ to modify) — a component's `impact` is
  degraded|partial|major, the app-wide status scale (`lib/status-scale.js`). On
  PATCH, `assigneeId` writes a timeline entry and `components` REPLACES the
  affected set rather than adding to it. Every mutation goes through
  `lib/incidents.js`: it emits the synthetic lifecycle events `incident_created`/`incident_status_changed`/`incident_resolved` through the org's **alert rules** (name/severity-matched like `bridge_insight`; reserved for alert rules — flows use native `incident.*` triggers, see docs/INCIDENTS-V2.md §3.2) and recomputes derived component status (worst impact across OPEN incidents; back to `operational` on the last resolve; manual component status is recomputed away on the next incident transition)
- `POST /api/cases/:id/promote` (lead+) — case → incident: prefills title,
  severity, components and assignee from the case (assignee defaults
  case-assignee → promoter), links the case and its event in `incident_links`, appends a case note; an open incident already linked to the case is returned with `already:true` instead of a twin. Case rows carry `incident:{id,label}|null`
- `GET /api/admin/components` → `[{id,name,group,status,ownerId,uptimePct,days:[{day,worst}]}]`; POST/PATCH/DELETE for lead+ (`status` ∈ operational|degraded|partial|major|maintenance — but derived from open incidents, see above; `ownerId` in PATCH sets/clears the component owner (`component_owners`, feeds auto-assign), must be an org member; `group` is a free label the component carries — the set of groups IS the distinct values in use, there is no group entity, and the admin UI offers the ones already in use plus "New group…" so a typo cannot silently mint a second one. PATCH audits as `component_update` naming the facts that actually changed — it logged `component_status … → operational` for a group rename before)
- **Status-page subscribers** (`lib/subscribers.js`, docs/INCIDENTS-V2.md slice 2) — e-mail double-opt-in, only available when a mail transport is configured AND `status_subscribers_enabled` ≠ '0'. Public: `POST /status[/:slug]/subscribe` (form) / `POST /api/status/subscribe?org=` (JSON) — honeypot + 3/min rate limit, **uniform `{ok:true}`** for new/pending/confirmed/invalid so the form cannot probe an address book; the confirm mail carries a single-use token link (48h TTL, hashed at rest). `GET /status/confirm?token=` shows a page with a button and `POST /status/confirm` (`token` in the form body) confirms — a link fetched by a mail scanner subscribes nobody; `GET/POST /status/unsubscribe` is deliberately two-step (mail scanners GET every link) and accepts the original token or the per-mail `id`+HMAC pair. Confirmed subscribers are mailed on every transition of a **published** incident and the moment one first becomes published (`lib/incidents.setStatus`/`setPublished` — one mutation path, so the REST API and MCP behave identically); each mail carries its own unsubscribe link. Admin (lead+, addresses are PII): `GET /api/admin/status-subscribers` → `{available,enabled,confirmed,pending,rows:[{id,email,confirmedAt,createdAt}]}`, `DELETE /api/admin/status-subscribers/:id`
- `GET /status[/:slug]/feed.xml` — Atom feed of the published incidents the status page shows (same payload, `.xml` beside the page URL like `.json`); XML-escaped, `<link rel="alternate">` on the page, works independently of e-mail subscriptions
- **Status pages** (`lib/status-pages.js`, `lib/status-branding.js`, `lib/status-domains.js`, schema v18). A status page is a ROW, not an implicit per-org thing: an org has a default page (slug = the org's slug, so every pre-v18 URL still resolves) and, on Enterprise, additional ones. A page is addressable, most specific first: its own **verified domain** → the dedicated **status host** when `OPSCAT_STATUS_HOST` is set (`status.<domain>/<slug>`, every page by slug including the default one; a bare root there redirects to the origin org's page) → its **slug** (`/status/<slug>`) → the origin default (`/status`). Setting the status host does not retire the `/status` paths — a status page URL ends up in runbooks. Slugs that would shadow an application path on that host (`api`, `app`, `v1`, `assets`, …) are reserved. Worth being honest about the trade: the usual argument for a separate status host is surviving the app being down, and that only holds for separate INFRASTRUCTURE — here it is the same process, so this is naming, not resilience. **Pricing shape** (see `plans.js`): the page's IDENTITY — logo, favicon, accent, light/dark, description, support/legal links — is **ungated on every plan including Free**, because a status page is public and a Free one wearing a generic OpsCat mark advertises us badly rather than pressuring an upgrade. What is paid for is distance from OpsCat and what costs us to run: `status_domain` (pro+), `status_whitelabel` + `status_css` (business+), `status_pages_multi` (enterprise). All four are refused on WRITE with a 403 (a switch that silently does nothing is worse than one that explains itself) **and** re-checked on RENDER, so a downgrade stops the behaviour without destroying the configuration — an upgrade restores it untouched. Admin (read lead+, write admin): `GET /api/admin/status-pages` → `{pages:[…], limits:{canWhitelabel,canCustomCss,canCustomDomain,canMultiPage}, maxAssetBytes, maxCssBytes, defaultAccent}`; each page carries `resolved`, the exact object the public page renders with, so the admin preview cannot drift from the page it previews. `GET /api/admin/status-pages/slug-available?slug=` → `{slug,available,reason}` (admin; asked while the create dialog is typed in, so a taken name is known before the submit — it answers free/taken only, never which org holds it, because the slug namespace is global). `POST /api/admin/status-pages` (`{name,slug,visibility}`), `PATCH /api/admin/status-pages/:id` (`{name?,slug?,published?,visibility?,accent?,theme?,description?,supportUrl?,legalUrl?,hidePowered?,customCss?,componentIds?}`), `DELETE …/:id` (never the default page), `POST …/:id/rotate-token`. **Components:** `componentIds` is a positive subset; NO rows means *all*, so a page that shows everything keeps doing so as components are added. An incident appears on a page when it touches one of its components — or names none at all, which is how an org-wide announcement is expressed. **Private pages:** `visibility:'private'` mints an unguessable `access_token`; the page answers only for `?k=<token>` (then remembered in an httpOnly cookie so the links on the page work without carrying the secret), sends `noindex` in markup and header, and **404s rather than 403s** — a 403 would confirm that a page with that slug exists. Rotating the token is the revoke button. **Assets:** `PUT|DELETE /api/admin/status-pages/:id/asset/:kind` (`logo`|`favicon`, body `{data}` base64 or a `data:` URI, ≤512 KB — the string length bound is DERIVED from that byte limit; it was left at `isStr`'s 500-character default, so the route refused every image over ~375 bytes and the upload never worked for a real logo). Typed by **magic bytes, not by the declared type**, and SVG is refused outright: `/status/logo` can be opened directly and an SVG there would execute on the status page's own origin. Public: `GET /status[/:slug]/logo|favicon` — same-origin (no CSP `img-src` entry needed), `nosniff` + `Content-Disposition: inline`, ETag/304, 404 while unpublished or private-without-secret. An unset favicon falls back to the logo. **Custom CSS:** appended to the page's own `<style>` block, ≤20 KB, and rejected (never stripped) when it contains a closing `</style>` — that one string would turn a stylesheet field into stored XSS. **Custom domains:** `POST /api/admin/status-pages/:id/domain` `{domain}` stores it UNVERIFIED and returns the two DNS records to create; `POST …/domain/verify` looks for the TXT challenge at `_opscat-challenge.<domain>` (records are joined before comparison — a value may be split at 255 bytes) and only then sets `domain_verified_at`; `DELETE …/domain` clears it. The CNAME that routes traffic is deliberately NOT the proof: a dangling CNAME from a former owner would otherwise hand the name to whoever asks next. Our own hostnames (`baseUrl`, `gridHost`) cannot be claimed. `GET /api/public/tls-check?domain=` is Caddy's on-demand-TLS gate and answers 200 **only** for a stored, verified, plan-covered domain — answering broadly would make the deployment an open certificate mint and burn the ACME rate limit. On its own domain the page serves at that host's ROOT (`/`, `/summary.json`, `/feed.xml`, `/logo`, `/favicon`, `/subscribe`, `/report`, `/confirm`, `/unsubscribe`) and every link it prints stays on that host.
- `GET /api/synthetics/locations` (own + visible managed incl. `booked`/`region`/`nodeStatus`; POST creates a self-hosted sensor agent → `{probeKey}` once), `POST /api/synthetics/locations/provision` (BYO-cloud: provisions into the org's own AWS/GCP account), `POST|DELETE /api/synthetics/locations/:id/book` (managed-location booking, plan quota `managedLocations`, premium = Enterprise plan), `GET|POST|DELETE /api/synthetics/cloud-credentials` (encrypted at rest, responses carry label+hint only), `GET /api/synthetics/provider-catalog`, `GET/POST/PATCH/DELETE /api/synthetics/checks` (types http|icmp|dns|tcp|traceroute; **`target` is validated on create AND on edit** — it has to be something the runner can resolve to a host, so a bare `https://`, a target with a space or a tcp port outside 1-65535 is a 400 naming what to type instead, rather than a live check that fails every interval with `invalid url` and reads as an endpoint being down. Syntax only: a single-label host (`core-switch-01`) is accepted, and whether an address may actually be probed stays with `assertPublicHost` at run time; http checks accept `assertions {status?, keyword?, jsonPath?, jsonValue?}` and record `certDaysLeft` for https — ≤14 days raises `tls_cert_expiring`. Reputation assets are not in this table at all — they have their own tables and API at `/api/reputation/*`), `GET /api/synthetics/results` (latest per check×location), `GET /api/synthetics/results/series?checkId=&locationId=&hours=`, `GET /api/synthetics/history?minutes=&buckets=` (bucketed uptime per check for the HeatBar — worst-status-wins per bucket: `ok`/`warn`/`bad`/`na`, plus `uptimePct` and avg latency per bucket), `GET /api/synthetics/results/route?locationId=`, `POST /api/synthetics/run`
- **On-Call** (docs/ONCALL-V1.md slices 1-2). Two gates, deliberately different: **configuration** (teams, schedules, rotations, policies) is lead+, because it decides who gets woken at 03:00; **operation** (raise / acknowledge / cancel an alert, and a person's own contact methods) is open to every member, because the human the alert reached is often the most junior on the rota and an ack they cannot perform is an escalation nobody can stop.
  - `GET /api/oncall/now` → `{at, schedules:[{scheduleId,name,timezone,teamId,user:{id,name,email,color}|null,via,configured}]}` — every schedule resolved for ONE instant. `user: null` with `configured: true` is a **gap** (somebody should be on call and nobody is); `configured: false` means the schedule has no participants and no overrides yet, which is not the same thing.
  - `GET/POST /api/oncall/teams`, `PATCH/DELETE /api/oncall/teams/:id` — `{name, members:[userId]}`. A team is a name and a member list: `members` REPLACES the current list wholesale, and a user outside the org is ignored. Deleting a team leaves its schedules alive (`team_id` → NULL).
  - `GET/POST /api/oncall/schedules`, `GET/PATCH/DELETE /api/oncall/schedules/:id` — `{name, timezone, teamId}`. `timezone` is an IANA name, **validated on write** so a bad zone can never reach the resolver. Each schedule carries its resolved `onCall`, `via` (`'override'` | `'layer:<position>'` | null), `gapSince`, `layers[]` and upcoming `overrides[]`.
  - `PUT /api/oncall/schedules/:id/layers` — `{layers:[{rotation:'daily'|'weekly'|'custom', intervalD, handoffAt, participants:[userId], restrict:{days:[1..7],from:'HH:MM',to:'HH:MM'}|null}]}`. Replaces the whole set (≤5 layers, ≤50 participants each): layers are ordered and interdependent — the LAST one with somebody available wins — so patching one at a time would let a client leave the ladder in a state the server never validated. `handoffAt`'s **local time-of-day** in the schedule's zone is the handoff time. A participant outside the org is a 400, never a silent drop: a rotation short by one is invisible.
  - `POST /api/oncall/schedules/:id/overrides` `{userId, startsAt, endsAt}`, `DELETE /api/oncall/overrides/:id` — an override beats every layer for its window; the most recently created one wins an overlap.
  - `GET /api/oncall/schedules/:id/timeline?from=&days=` → `{shifts:[{startsAt,endsAt,userId,user,via}]}` (≤60 days) — coalesced runs, sampled from the resolver rather than solved, so it cannot disagree with `/now`.
  - A schedule that resolves to nobody raises the pipeline event **`oncall_gap`** (severity 70, device = schedule name), once per episode and re-armed when covered again.
  - `GET/POST /api/oncall/policies`, `PATCH/DELETE /api/oncall/policies/:id` — `{name, repeatN (0-5), highMin, hours:{days,from,to,tz}|null, steps:[{timeoutM, targets:[{kind:'user'|'schedule'|'team', refId}]}]}`. A policy is a **ladder, not a graph**: ordered rungs, one timeout each, an optional repeat, no branches and no conditions. `steps` replaces the whole set (≤10 steps, ≤20 targets each) for the same reason layers do. Every response carries `worstCaseMinutes` = `Σ timeoutM × (repeatN + 1)` — computed server-side so the editor cannot show a second answer. A target outside the org is a 400.
  - `GET /api/oncall/alerts?status=live|active|acked|exhausted|canceled|resolved|all&limit=` and `GET /api/oncall/alerts/:id` (adds `attempts[]` — who was notified, on which rung, how they were resolved). `nextAt` is when the current step escalates, null when nothing is ticking.
  - `POST /api/oncall/alerts` `{subjectKind:'case'|'incident', subjectId, policyId, urgency?, message?}` → 201, or **200 with the SAME alert** when one is already live for that subject+policy (idempotent — a flaring event must not ring the same person twice), or **202 `{suppressed:'maintenance'|'hours'}`**. A policy with no steps, an unknown subject and an already-closed subject are all 400: a ladder that cannot ring anybody is refused when it is wired up, not discovered at 03:00.
  - `POST /api/oncall/alerts/:id/ack` — any member. 409 when the alert is not `active`. `POST /api/oncall/alerts/:id/cancel` — stops the chain for the subject.
  - `POST /api/cases/:id/ack` — acknowledges the case AND whatever is escalating about it; 409 when it is already acknowledged and nothing is ringing. Writes `cases.acked_at`/`acked_by`, never `assigned_user_id`.
  - `GET /api/oncall/me` → `{methods[], rules[], fallbackEmail, shifts[]}`; `POST /api/oncall/me/methods` `{kind:'email'|'ntfy'|'telegram'|'pushover', address, label?}`, `DELETE /api/oncall/me/methods/:id`, `PUT /api/oncall/me/rules` `{rules:[{urgency:'high'|'low', delayM, methodId}]}` (whole set). **Every query is scoped to the caller** — a contact address is visible only to its owner. `sms`/`voice`/`push` answer 400 rather than being stored: their encryption story is slice 3, and a method that accepts an address and then sends nothing is the failure this module exists to prevent.
  - `GET /a/:token` renders a confirmation page, `POST /a/:token` performs the acknowledgement. Public and session-free — the token IS the credential (32 random bytes, SHA-256 at rest, single use, 24 h). It is two-step because mail scanners fetch every link in a message; a wrong, expired and already-used token get the same answer.
  - Alert rules gained `targetType:'channel'|'policy'` + `policyId` (`/api/rules`). A `policy` rule raises an alert instead of notifying a channel — this is what makes on-call work with zero flows. Every pre-existing rule keeps its behaviour, because `channel` is the default.
  - Pipeline events raised by the chain: **`alert_exhausted`** and **`alert_undeliverable`** (both severity 85). A `policy` rule may not target those or `oncall_gap` — the refusal is recorded in the notification log.
  - **Loud channels (slice 3).** `POST /api/oncall/me/methods` now accepts `sms` and `voice`; the number must be international format (`+4915112345678`) and is stored **encrypted**. `POST /api/oncall/me/methods/:id/verify` sends a six-digit code by SMS (hashed at rest, 15-minute TTL); `POST .../verify/confirm` `{code}` — a wrong code counts, five spend it (429), and an expired one is refused. **Verification is per organization** (migration 046): the code is bound to the organization it was sent through, a confirm in another one is a `400` that spends no try, and the number rings only in organizations that verified it. `GET /api/oncall/me` reports per method `verifiedAt` (in THIS organization, else `null`) and `verifiedElsewhere` (in another organization of the same person — the UI offers "Verify here"). An unverified sms/voice method is never used, and `blockedReason` uses the same words as the delivery log. `POST /api/oncall/me/methods/:id/test` sends a test through the REAL delivery path.
  - `GET /api/oncall/me/push-key` → the VAPID public key (stored once — regenerating it silently invalidates every browser). `POST /api/oncall/me/push` `{subscription, label}` registers a browser as a `push` contact method, encrypted at rest and deduped by endpoint. On iOS Safari a subscription cannot be created at all until the site is installed to the Home Screen.
  - **The mobile app as a contact method (kind `app`).** `GET /api/oncall/me/app-push` → `{available, platforms}` — asked by the app BEFORE its permission screen; `available` is false on a server with neither an Apple key nor a push relay (`OPSCAT_PUSH_RELAY_URL`). `POST /api/oncall/me/app-push` `{platform:'ios', token, environment?:'production'|'sandbox', label?}` → 201 `{id}`, or 200 `{id, already:true}` for a token that is already registered (the app calls it at every start); 400 for a malformed token and **400 while the server cannot deliver** — a method that takes a device and rings nothing is refused, not stored. The token is encrypted at rest and shown to its owner only as its label. Remove it with `DELETE /api/oncall/me/methods/:id` (the app does on sign-out). A notification carries `{title, body, alertId, orgId, server}`: what happened, the record and severity, and enough for a tap to open that alert — never the alert's free-text note.
  - **Who has the app (admin).** `GET /api/oncall/app-devices` → `{available, members:[{userId, name, email, role, devices:[{id, label, platform, environment, createdAt}]}]}` — every active member of the organization, with the phones they registered (possibly none); a device token is never returned.
  - **Fire drills (admin).** `POST /api/oncall/drills` `{userIds, title?, message?}` rings the named members with a REAL alert — one alert per person, so each answer is timed on its own — delivered the way a page would be (their high-urgency notification rules, else every contact method, else the account e-mail). Every channel says it is a drill (`[OpsCat DRILL]`, "Fire drill: …", severity 60); it does not escalate, ignores maintenance windows and support hours, and is not counted in the on-call analytics → 201 `{id, results:[{userId, alertId, delivered}]}`. 404 if any id is not a member (nothing is rung), 400 for nobody. The alerts appear in `GET /api/oncall/alerts` with `subjectKind: 'drill'` and are acknowledged through the ordinary `POST /api/oncall/alerts/:id/ack`; an acknowledged drill alert ends at once (`resolved`), an unanswered one after an hour (`exhausted`). `GET /api/oncall/drills` → recent drills with `people:[{userId, name, alertId, status, channel, error, ackedAt, ackSeconds}]` — `ackSeconds` is null until answered, never 0. `POST /api/oncall/drills/:id/end` stops asking whoever has not answered (409 once ended). `POST /api/oncall/alerts/:id/cancel` refuses a drill alert: cancelling goes by subject and would silence everybody's.
  - `POST /v1/push/relay` (hosted service only; 404 elsewhere) — `{device:{platform, token, environment}, notification:{title, body?, alertId?, orgId?, server?}}` → 200 `{ok:true}`, **410 `{gone:true}`** when Apple has retired the device (the sender deletes it), 502 with Apple's reason otherwise. No credential: the device token is the capability; rate-limited per sender and per device. This is how a self-hosted OpsCat reaches the app. A silent widget refresh is `notification:{kind:'refresh', orgId?, server?}` (no title): it goes to Apple as a background push and carries nothing else — any other field is dropped.
  - `GET /v/:token/twiml` and `GET /v/:token/ncco` answer the provider's call flow — speak the alert, then gather one digit — and **do not acknowledge**: the provider fetches them before the phone rings. `POST /v/:token/digits` (Twilio, form) and `POST /v/:token/digits-json` (Vonage) acknowledge only on the digit `1`. Twilio's request signature is verified when that provider is configured.
  - `GET/PUT /api/admin/telephony` (admin) — `{provider:'twilio'|'vonage'|'webhook'|'', account, secret, from, webhookUrl, priceSmsMicros, priceVoiceMicros}`. The secret is stored encrypted and **never returned**; GET reports `hasSecret` and `configured`. A `webhook` gateway receives `POST {source, kind:'sms'|'voice', to, text, ackUrl}` through `safeFetch` and may answer `{id, price}`.
  - Plan features **`sms`** and **`voice`** from `pro` up — the only two in On-Call. Everything else, including the whole escalation chain, is ungated on every tier and in the community edition. The check happens at SEND time against the alert's org, because a contact method belongs to the person and the same human may be on call for two orgs.
  - `notifications.cost_micros` records what a metered message cost — from the provider when it reports one, from the org's configured per-message figure when it does not.
  - `GET /api/oncall/analytics?range=7d|30d|90d` (slice 5) → `{mtta:{avgMs,acked,unacked,daily[]}, escalation:{raised,escalated,acked,exhausted,rate,exhaustedRate}, perPerson[], perSchedule[], cost:{micros,messages}, truncated}`. **MTTA counts only cases that were actually acknowledged** — averaging the unacknowledged ones in as zero would make a team that answers nothing look fast, so they are reported separately as `unacked`. `perPerson` folds `alert_attempts` in **each person's own local time** (out of hours = before 08:00, from 18:00, or a weekend; a night = 22:00–06:00) using the same `localParts` the rotation engine uses; `timezone`/`tzSource` say which zone was used and where it came from (`user` → `schedule` → `utc-fallback`), because a figure computed in the wrong zone is worse than none. `truncated: true` means the per-person fold is a sample of the most recent 20 000 attempts, not a total.
- **Reputation** (blocklist monitoring — own feature, own page, **own tables**: `reputation_assets` + `reputation_runs` (time series, pruned) + `reputation_listings` (one row per episode of being listed, with `firstSeen`/`resolvedAt`, kept)): `GET /api/reputation/assets` (each asset carries `status` (`listed`|`informational`|`clean`|`unknown`|`pending`), `kind` (`ip`|`domain`), `rdns`, `worstTier`, `listings[{name,zone,tier,codes,url,subject,firstSeen,lastSeen,resolvedAt}]` (`subject` null = the asset itself, otherwise the mail server the finding is about, e.g. `mail4.example.com [1.2.3.4]`), `mxHosts[{host,ip,provider,listed,covered}]` (domain assets: the servers behind its MX records, each with its own verdict — the domain's RHSBL result says nothing about them. `provider` non-null means the host is delegated to a mail platform and was deliberately NOT queried: a DNSBL is consulted by the receiving server against the *sending* address, and a cloud MX only accepts, so a listing there is neither actionable nor meaningful — and querying it would spend the address budget the org's own relays need) — **currently open episodes only**, `policy[]`, `unavailable[]`, `errored[]`, `zonesQueried`, `zonesTotal`, `lastCheckedAt`), `GET /api/reputation/overview` (KPI counts + `coverage {ip:{queried,total,unavailable}, domain:{…}}` — per kind, because the denominators differ: 31 IP lists vs 8 domain lists), `GET /api/reputation/assets/:id/history?limit=` (**every** episode, open and delisted, newest first — answers "how long were we on Spamhaus in March", which the previous sample-based model could not), `POST /api/reputation/assets` (`{target, intervalS?}` — target is a bare IP or domain, no scheme/path; stored normalised and de-duplicated on its canonical key, so `MAIL.Example.com.` 409s against an existing `mail.example.com`; interval floor **1h** — the feature's own, not the plan's — ceiling 24h, default 6h; counts against the plan's `checks` budget), `PATCH /api/reputation/assets/:id` (`{enabled?, intervalS?}`), `DELETE /api/reputation/assets/:id` (runs + listings cascade), `POST /api/reputation/assets/:id/run` (synchronous re-check, returns the fresh asset), `GET /api/reputation/zones` (the curated zone catalog with tiers), `POST /api/reputation/discover` (lead+ — `{domain}` → reads its SPF record and returns `{spf, lookups:{used,limit,permerror}, candidates:[{target,kind,source,alreadyMonitored}], pools:[{include,via,lookups}], ranges:[{range,via}], warnings[], queries}`; only mechanisms written directly in the record become candidates — an `include:` is a provider's shared pool and is reported rather than offered, while `redirect=` recurses as top-level per RFC 7208 §6.1 — and the RFC 7208 lookup budget falls out of the same walk, so a record above 10 lookups is flagged as the PermError it is), `POST /api/reputation/assets/bulk` (lead+ — `{targets:[], intervalS?}`, max 100; reports `{added, skipped:[{target,reason}]}` per target rather than failing the batch, and dedupes within the batch as well as against existing assets). A listing raises `reputation_listed` (severity by tier: critical 85 / standard 65; informational never alerts) rather than `synthetic_check_failed` — the asset is reachable, it is just undeliverable; delisting raises `reputation_cleared` (severity 20, below the alerting floor) so a `close_event` automation can finish the raise and close its case. `unavailable` zones are **unknown, not clean** — but a finding outranks a partial run: if some zones answered and listed the asset the status is `listed`, with the incompleteness still reported in `error`. An open episode is only ever resolved by a zone that **answered that run**, so a resolver having a bad day cannot silently erase a live listing. Reputation is server-local and that is now structural rather than guarded: the engine is the only writer of runs and listings and acts on evidence it gathered itself, so a probe key has no path to forge a listing or overwrite one. It is likewise unreachable from `POST /api/synthetics/run` and MCP `opscat_run_checks` — use the lead-only per-asset run.

- `GET /api/vendors` → `[{id,slug,name,feedType,feedUrl,pageUrl,intervalS,enabled,componentId,status,lastCheckedAt,lastError,activeIncidents}]` (`status` ∈ unknown|operational|degraded|partial|major|maintenance); `GET /api/vendors/catalog` → bundled vendor catalog `[{slug,name,feedType,feedUrl,pageUrl,domains}]`; `GET /api/vendors/:id` → vendor + `components:[{name,status,updatedAt}]` + `incidents:[{id,remoteId,title,status,impact,url,startedAt,resolvedAt,updatedAt}]`; `POST /api/vendors` (lead+) — `{slug}` from the catalog **or** custom `{name, feedType:'statuspage'|'instatus'|'slack'|'gcp'|'aws'|'heroku'|'statusio'|'rss', feedUrl, pageUrl?}` (https only, SSRF-guarded), `intervalS?` 60–3600 (default 120), polls immediately; `PATCH /api/vendors/:id` (lead+) — `{intervalS?, enabled?, componentId?}` (`componentId` mirrors the vendor state onto an own status-page component, `null` unmaps); `DELETE /api/vendors/:id` (lead+); `POST /api/vendors/:id/poll` — check now. New vendor incidents raise `vendor_incident` events (severity by impact: critical 90, major 82, partial 75, minor 55, maintenance 25, unknown 65), recovery raises `vendor_recovered` (20)
- `POST /api/vendors/detect` (lead+) — `{url}` of any status page → auto-detects the machine-readable feed behind it (Statuspage/incident.io shim, Instatus, Heroku, Slack-style, Google dashboards, status.io page-id extraction, RSS/Atom `<link>` discovery) → `{feedType, feedUrl, pageUrl, name, preview:{status,components,incidents}}`; 422 when nothing supported is found. Custom feed URLs are normalized on create (lowercase host, no trailing slash) so identical vendors across orgs share one polling fetch
- `POST /api/vendors/subscribe-catalog` (lead+) — subscribe the org to every catalog vendor it doesn't monitor yet (interval 300 s) → `{added, total}`; used to seed the public vendor grid
- Public vendor grid (no auth, off by default — publish with setting `vendor_grid_published=1` or env `OPSCAT_GRID_PUBLISHED=1`): `GET /api/public/vendor-grid` → `{updatedAt, total, disrupted, counts:{total,green,warn,red}, vendors:[{slug,name,status,activeIncidents,userReports60m,uptimePct,days:[{day,worst}],pageUrl,lastCheckedAt}]}` (org 1's monitored vendors, cached 60 s; `uptimePct`/`days` come from the per-minute `vendor_days` rollup, 45-day window); HTML at `GET /vendor-grid` (query params: `view=grid|list` — list shows 45-day heatbars + uptime, `f=all|green|warn|red` filter pills), and served as the front page on the grid host (`OPSCAT_GRID_HOST`, default `radar.opscat.io` — Caddy vhost included, DNS record required). Community signal: `POST /vendor-grid/report` (form) / `POST /api/public/vendor-grid/report` (JSON) — `{slug}` + honeypot `website`; per-IP rate limit, one report per visitor per vendor per hour, salted IP hash only, pruned after 30 days; grid shows `userReports60m`, ≥5 reports/60 min raise a `vendor_reports_spike` event in org 1
- `GET /api/superadmin/custom-vendors` (super-admin) — custom feeds across all orgs grouped by URL with org counts: the curation signal for catalog promotion (never public)
- `GET /api/status-reports?hours=` → `{total, reports:[{ts,component,message}]}` — anonymous problem reports submitted on the public status page. Public submission: `POST /api/status/report[?org=slug]` (JSON) or the status page's own form (`POST /status/report`, `POST /status/:slug/report`, urlencoded) — `{componentId?, message?}` + honeypot field `website`; rate-limited per IP (3/min), one report per visitor per 10 min, stores only a salted IP hash. ≥ `status_reports_threshold` (default 5) reports in 15 min raise a `user_reports_spike` event (severity 75, 85 at 3× threshold, re-raised at most every 10 min)
- **An org admin is not an account admin.** `PATCH /api/admin/users/:id` with `name`,
  `active` or `resetPassword` changes the ACCOUNT, which is one global row per e-mail
  address — so it answers `403` unless the account is this organization's own (home
  org here, no membership anywhere else, not a super-admin) or the caller is a
  super-admin. `role` and `remove` are the organization's and always allowed. Before
  this guard any org admin could attach an existing address and then deactivate,
  rename or password-reset it everywhere.
- `GET /api/admin/users` (lead+) lists org **members** with their per-org role. POST/PATCH admin only: POST with a known e-mail **invites** that existing account: where a mail transport is configured its owner is mailed a single-use join link (7 days) and the answer is `{invited:true, email}` — no membership exists until they open it, and nothing about the account is returned. (`{id, added:true}`, attached at once, only without a mail transport, or on a self-hosted instance whose mail failed; on the cloud a failed send is `502` and attaches nothing.) Unanswered invitations are listed by GET with `invitation:true` (address and offered role only) and withdrawn with PATCH `{revokeInvitation:true}`. An unknown e-mail creates a user; PATCH `{role}` sets the per-org role, `{remove:true}` drops the member from this org, `{resetPassword:true}` resets the password.

  Creating a user and resetting a password both have **two outcomes**, and the answer says which:

  | Mail transport | Answer | Account state |
  |---|---|---|
  | configured | `{invited:true, email}` | no password at all; a single-use activation link, valid 7 days, was mailed |
  | none | `{initialPassword}` | that password is set and `must_change_password = 1` — hand it over out of band |
  | send failed | `{initialPassword, mailFailed:true}` | same as above; the account is never left unreachable |
  | `manual:true` in the body | `{initialPassword}` | the deliberate escape hatch — a mailbox that is not reachable yet, a shared NOC account. Only the literal `true` takes it. **Community only**: on the cloud, where the address is arbitrary and may belong to somebody who has not signed up yet, `manual` is ignored whenever mail works (a one-time password for a stranger's address is an account waiting to be claimed) |

  `GET` also returns **`pending`** per row — an unused, unexpired activation link is
  outstanding. Derived from the token, not from an empty password: an SSO account has no
  password either and is not pending, and an expired link needs re-inviting.

  **`POST /api/superadmin/orgs`** (platform-initiated org creation) takes the same three
  outcomes, plus one of its own: an address that already has an OpsCat account becomes
  the owner of the new organization (`{attached:true}`) rather than being refused —
  multi-org is a supported shape. Nothing is issued and nothing is mailed in that case.
  New organizations start on `free` with **no** `trial_ends_at`: `free` is a forever
  plan, nothing ever read that column to expire anything, and the billing page showed a
  trial end date on a plan that does not end.

  The link path is the default wherever mail works: it means no shared secret ever exists, so there is nothing for the forced-change dialog to guard. See `server/src/lib/invites.js` and `server/e2e-invite.js` (61 checks).
- `GET/POST/PATCH /api/admin/apikeys` (lead+) — POST → `{key}` shown once (scopes: `ingest`, `agent`, `probe`, `api`, `enroll`; `collector` keys only come from `POST /api/syslog/endpoints`)
- `GET/POST/PATCH/DELETE /api/admin/snmp/targets` (lead+) — `{name,host,port,version:'2c'|'3',community?,oids:[{oid,label}],intervalS}`; v3 instead of community: `{v3User, v3Level:'noAuthNoPriv'|'authNoPriv'|'authPriv', v3AuthProtocol:'sha'|'md5', v3AuthKey, v3PrivProtocol:'aes'|'des', v3PrivKey}` (keys stored encrypted, never returned)
- `GET /api/admin/agents` (`{id,name,group,hostname,platform,version,active,autoUpdate,lastSeenAt,online}`), POST (lead+, `{name,group,autoUpdate?}` default true) → `{token}` once — the name is unique **within the org** (`409` on a duplicate; it was globally unique until migration 036, which both leaked another tenant's names and made onboarding's fixed `my-first-server` claimable once per instance), PATCH `/:id` `{autoUpdate}`, `GET /api/admin/agents/:id/metrics?hours=` → one row per minute `{ts,cpu_pct,load1,mem_used,mem_total,disk_used,disk_total,net_rx,net_tx,disks}`. `disks` is every local disk the agent found, `[{mount,device,fstype,readonly,used,total,inodesUsed,inodesTotal}]`, sizes in bytes (agent >= 0.5.0; `null` from an older agent); `disk_used`/`disk_total` stay the root filesystem. `POST /v1/agents/metrics` raises per disk, with the mount point as the event target: `host_disk_high` (>= 90 % full; no target for `/`), `host_disk_filling` (full within 6 h at the last hour's growth), `host_disk_inodes_high` (>= 90 % of inodes), `host_disk_readonly` (was writable, now read-only) and `host_disk_missing` (in the previous sample, gone now)
- **Host inventory** (agent >= 0.6.0) — `GET /api/admin/agents/:id/inventory?q=` → `{inventory: null}` if the agent never reported one, else `{inventory:{ts,os:{id,versionId,name,kernel,arch},ports:[{proto,addr,port,process}],services:[name],packageManager,packageCount,packages:[{name,version}]}}`; a part that is `null` is NOT KNOWN (the host lacks the tool), not empty; `q` filters packages by name (case-insensitive substring). `GET /api/admin/agents/:id/inventory/changes?days=` (1-90, default 7) → `[{ts,kind,name,oldValue,newValue}]` newest first, `kind` ∈ `port_opened|port_closed|package_added|package_removed|package_changed|service_started|service_stopped|os_changed` (kept 90 days). `GET /api/admin/inventory/search?package=&port=` → `{matches:[{agentId,agent,kind:'package'|'port',name,version}],truncated}` across the org's agents (`version` is the listening process for a port; empty with neither). All three are schema-first and in `/openapi.json`. **Outside-in port check** (agent >= 0.7.0): `GET /api/admin/inventory/exposure?all=1` → `{enabled,allowedPorts:[n],ports:[{agentId,agent,port,process,open,openOn:[ip],allowed,checkedAt,firstOpenAt}]}` — the listening TCP ports of each host that answer a connect from the OpsCat server (open ones only without `all=1`); hosts are checked every 6 h on the address the agent was observed connecting from (`POST /v1/agents/address`, agent token, body ignored), never a private one. An open port that is not allowed raises `host_port_exposed` (severity 65; 85 on a port that belongs to a database or an admin service — MongoDB, PostgreSQL, MySQL, Redis, Elasticsearch, the Docker API, Remote Desktop …, `DANGEROUS_PORTS` in `engine/exposure.js`). Allowed = org setting `exposure_allowed_ports` (comma-separated, default `22,80,443`, via `PATCH /api/admin/settings`) plus the host's own list (`PATCH /api/admin/agents/:id` `{exposureAllowedPorts:[n]}`, returned by `GET /api/admin/agents`); `exposure_checks` `'0'` switches the check off for the org. Written by `POST /v1/agents/inventory` (agent token): each report is diffed against the previous snapshot; a listener on a non-loopback address below port 32768 that appears raises `host_port_opened`, one that disappears `host_port_closed` — never on the first report
- `GET/PATCH /api/admin/settings` — `GET` also returns two computed, read-only fields: `retention_logs_days_max` (the plan's log-retention ceiling in days, `''` = none) and `retention_logs_days_effective` (what the cleanup actually applies today). `PATCH` validates `retention_logs_days` as a whole number 1-3650 **and** against the plan ceiling — over-plan is a 400 naming the limit, not a silent clamp. Keys: `org_name, backend_label, status_published, retention_logs_days, onboarding_done, onboarding_role, onboarding_goal, onboarding_source, alert_email_from, auth_email_from, msteams_webhook_url, telegram_bot_token, pushover_token, classifiers, status_reports_enabled, status_reports_public, status_reports_threshold`. `onboarding_done` is `'0'` on a fresh cloud org and flipped to `'1'` when its admin finishes/skips the first-run setup flow; `onboarding_role/goal/source` capture the personalization answers (source = acquisition channel, only asked on a user's first org) for later analysis
- `GET /api/admin/pipeline/stats?range=24h|7d|30d` → `{range, step, buckets:[{bucket,lines,bytes,events}], totals:{lines,bytes,events}, peak}` — ingest throughput from the hourly `ingest_stats` counters (hour buckets for 24h, day buckets otherwise, gaps zero-filled). `peak` = `{source:'minute'|'hour', lines, bytes, at, perSecond, coveredFrom}` is the busiest MINUTE, read from `ingest_minutes` (48h deep) — the burst the ingest has to survive. `source:'hour'` means those counters do not reach into the range, so there is **no** per-second figure and the UI says so rather than dividing an hourly average by 60
- `GET /api/admin/pipeline/classifiers` → `{builtin:[…], custom:[…]}` (rule shape: `{pattern, flags, name, severity, targetGroup?, enabled?}`); `PUT` (admin) replaces the org's custom rules `{classifiers:[…]}` (≤100 rules, patterns validated, live reload — no restart). **`enabled: false` is a draft**: stored, listed and dry-runnable, but skipped when the chain is compiled. Only the literal `false` drafts a rule — a rule stored before drafts existed has no `enabled` key and keeps classifying
- `POST /api/admin/pipeline/test` — `{line, sev?}` → `{match:{name,severity,target,source:'custom'|'builtin'|'syslog',pattern}|null, caseThreshold}` — runs ONE pasted line through the org's classifier chain, nothing is stored
- `POST /api/admin/pipeline/dryrun` (admin) — `{pattern, flags?, name?, severity?, targetGroup?, hours?}` → backtests a rule against the logs already stored: `{hours, scanned, matched, shadowed, takeover, fresh, events, cases, samples:[{ts,device,line,target,replaces}], truncated, timedOut}`. Read-only — nothing is classified, stored or alerted. The three outcome counts assume the rule's real position (appended last among the custom rules, which run before the built-ins): **shadowed** = an earlier custom rule already matches, so this rule would never fire; **takeover** = a built-in or the syslog floor classifies it today; **fresh** = nothing classifies it today. `events`/`cases` are distinct dedupe keys (`name|device|target`), cases only when `severity ≥ 60`. Bounded to the newest 20 000 lines and a 2 s budget, both reported rather than silently applied
- `GET /api/admin/scout[?status=pending|approved|dismissed]` — **Scout**: templates mined from unclassified log lines (masking + Drain-style grouping in `engine/scout.js`), ordered by frequency. Admin actions: `POST /api/admin/scout/:id/suggest` asks the org's LLM (see AI below) for `{name, severity, skip, reason}` (stored on the row); `POST …/:id/dryrun` `{targetIndex?, severity?, name?, hours?}` → `{pattern, captureGroup, tooLong}` plus the `pipeline/dryrun` counts — the generated regex is returned by the SERVER (same `templateToPattern()` that writes the rule), so the preview can never disagree with the rule; `POST …/:id/approve` `{name, severity, targetIndex?, enable?}` converts the template into a custom classifier rule (placeholder `targetIndex` becomes the capture group / event target), **as a draft** (`enabled:false`) unless `enable:true` — Scout proposes, a human switches it on under Classifiers; audited as `scout_draft` / `scout_approve`; `POST …/:id/dismiss` hides it for good (kept so it is never re-suggested). Pending templates age out after 14 days, dismissed after 90; max 500 pending per org (lowest counts evicted)
- `GET/POST/PATCH/DELETE /api/admin/automations[/:id]` (lead+ to modify) — automation objects `{name, enabled, trigger:{event ('*'=any), severityMin}, actions:[…], cooldownM}`; action types: `{type:'close_event', raiseEvent, matchTarget?}` (lifecycle: the trigger event finishes the matching open raise event + closes its case), `{type:'assign_case', userId}` (`userId` must be a member of this organization — `400` otherwise), `{type:'webhook', url}`. Max 5 actions; at most one run per event dedupe key and cooldown. `GET /api/admin/automations/runs?limit=` lists recent runs from the audit trail (action `automation_run`, system actor)
- `GET/PUT /api/admin/ai` (admin) — org LLM override `{baseUrl (OpenAI-compatible API root), model, apiKey (write-only, stored encrypted; '' clears)}`; GET reports `{org:{baseUrl,model,hasKey}, platformConfigured, effectiveSource:'org'|'platform'|null, effectiveModel}` — never key material. `POST /api/admin/ai/test` dry-runs a one-line prompt against the effective endpoint → `{ok, source, model, latencyMs}` or 502
- `GET /api/admin/system`, `GET /api/admin/audit` (admin)

## Billing (EE, `/api/billing`)

| Method & path | Notes |
|---|---|
| GET `/api/billing/status` | plan, subscription status, current period end, usage vs limits |
| POST `/api/billing/checkout` | `{plan}` (admin) → `{url}` — Stripe Checkout session |
| POST `/api/billing/portal` | (admin) → `{url}` — Stripe customer portal |
| POST `/api/billing/webhook` | Stripe events; HMAC signature-verified, no session |
| POST `/api/billing/setup` | (super-admin) idempotently creates products/prices in Stripe |

Plan limits (`server/src/plans.js`) are enforced on create routes (users, API keys,
agents, SNMP targets, checks, sensors): exceeding a limit returns
`402 {error, limit, plan}`. Feature flags in the same file gate cloud capabilities via
`hasFeature` — e.g. `multi_org` (multiple organizations per account), enabled on every
plan by default. CE enforces nothing.

`statusSubscribers` (50 / 500 / 5 000 / ∞) is the one limit that is not enforced on a
create route, because its "create" is an anonymous form. It counts **confirmed**
subscribers only — a pending double-opt-in may never complete, and letting unconfirmed
rows consume the allowance would let a stranger exhaust an org's quota by typing
addresses into the public form — and it is checked when a NEW address subscribes, never
at confirm time, so a visitor already holding a confirm mail is never met with "link
invalid". The org simply stops taking sign-ups; the answer stays the uniform `{ok:true}`
every other subscribe outcome gives, so the limit is not an enumeration signal either.
It sits beside `MAX_PER_ORG` in `lib/subscribers.js`, which counts *every* row and is an
abuse bound, not a commercial one.

## Mobile-app crash reports (EE, cloud only, `/api/app`)

The OpsCat mobile app keeps a report on the phone when it fails and sends it at the next
start to the server it is signed in to. Only the cloud service mounts these routes; a
self-hosted server answers 404 and the app drops its reports.

| Method | Path | Auth | |
|---|---|---|---|
| POST | `/api/app/crashes` | session / OAuth | `{kind: 'fatal'\|'error'\|'render', message, stack?, screen?, platform: 'ios'\|'android', osVersion?, appVersion, build?, occurredAt}` → 201. Fields are cut (message 500, stack 8000, screen 120) and control characters removed; a time in the future is replaced by the arrival time. 400 on a missing field, 429 when one person sends too many (a crash loop). Kept 90 days. |
| GET | `/api/app/crashes` | super-admin | Groups of the last 30 days: `{groups: [{fingerprint, latestId, kind, appVersion, message, count, users, firstSeen, lastSeen}]}`. The fingerprint is computed by the server. |
| GET | `/api/app/crashes/:id` | super-admin | The newest 20 reports of the group report `:id` belongs to, with the sender's e-mail and organization. 404 for an unknown id. |

## Super-admin (EE, `/api/superadmin` — requires `is_super_admin`)

Organizations:

- `GET /api/superadmin/overview` → platform counts, incl. **`pendingOrgs`** (signups
  waiting for a decision).
- `GET /api/superadmin/orgs?q=` → every organization, **pending first**, each with
  `ownerEmail`; `q` matches name, slug and owner address.
- `GET /api/superadmin/orgs/:id` → one organization in full: `{org, origin, users,
  usage, plan, keys, agents, checks, sessions, activity}`. `origin` is the audit row
  the creating path wrote (how it came to exist, by whom, from which address);
  `keys` carry prefix and scopes, never a secret. `404` for an id that is not a uuid.
- `POST /api/superadmin/orgs/:id/approve` → `{ok, notified:[email…], mailFailed?}`.
  Only for `pending` (`409` otherwise; two operators pressing at once produce one
  approval and one `409`, and one mail). A mail that fails does **not** undo the
  approval — `mailFailed:true` says the operator has to tell the owner.
- `POST /api/superadmin/orgs/:id/reject` → `{ok, removed:[email…]}`. Only for
  `pending`. Deletes the organization and every account that belongs nowhere else;
  an account with another membership is kept and re-homed. Audited in the PLATFORM
  organization, because the rejected one no longer exists.
- `PATCH /api/superadmin/orgs/:id` (`plan`, `status`) — a `status` change on a
  `pending` organization is a `409`: approving is its own verb because it mails the
  owner. `POST …/impersonate` is a `409` for a pending organization too.
- `DELETE /api/superadmin/orgs/:id` — members whose HOME organization this is, and
  who belong to another one, are re-homed first (`users.org_id` cascades, so they
  used to be deleted with it).

Managed sensor fleet: `GET|POST /api/superadmin/platform-credentials`,
`GET|POST|PATCH|DELETE /api/superadmin/managed-locations` (provision with the
platform AWS/GCP credentials; PATCH toggles `visible`/`premium`; teardown
revokes the probe key before destroying the VM).

- `GET /api/superadmin/managed-locations/:id` → one location in full: everything the
  list row carries, plus `providerInstanceId`, `agentVersion`, `credential
  {id,label,hint}`, `nodeCreatedAt`, `lastSeenAt`, `checks`, `tenantOrgs
  [{id,name,plan}]` and `timeline`. The list keeps `tenants` as a COUNT and so does
  this — one field name, one shape, both endpoints.
- `timeline: [{ts, user:{id,n,i,c}|null, action, detail}]`, oldest first. `user: null`
  = the platform acted (a probe checked in), not a person. Actions: `provisioned`,
  `instance_created`, `provision_failed`, `online`, `visibility`, `premium`,
  `teardown`, `instance_destroyed`, `teardown_failed`.
- The rows are written by POST (provision, and the failure path), PATCH (only for a
  field that actually changed) and DELETE, plus the probe's first check-in. They live
  in `node_timeline`, which has **no foreign key to the location on purpose**: teardown
  deletes the location row, and the history has to outlive its subject — see
  `docs/ARCHITECTURE.md` § Managed fleet history.

| Method & path | Notes |
|---|---|
| GET `/overview` | platform KPIs: orgs, users, MRR, ingest volume |
| GET/POST `/orgs` · GET/PATCH/DELETE `/orgs/:id` | manage organizations (plan, status) |
| POST `/orgs/:id/impersonate` | switch the session into that org (audited) |
| GET `/super-admins` | list platform super-admins |
| POST `/super-admins` | `{email}` — grant the flag to an existing account (audited) |
| POST `/users/:id/super-admin` | grant/revoke the platform role by user id (self-demote rejected) |
| GET/PUT `/ai` | platform LLM default (OpenAI-compatible `{baseUrl, model, apiKey}` — key write-only/encrypted); orgs without their own Settings → AI & Voice override use this |
| GET `/audit` | platform-wide audit trail |

Errors are always JSON `{error}` with proper status codes. Rate limits: auth 10/min/IP,
API 300/min/session, ingest 600/min/key → `429`.
