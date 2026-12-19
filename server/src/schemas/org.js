'use strict';
/* Shapes for the organisation's own identity (routes/admin.js, routes/public.js).
 *
 * Written under the rule the rest of /api was converted under and stated in
 * docs/API-CONTRACT.md: **the schema describes; the handler keeps deciding.**
 * The upload body is the clearest case — `putAvatar` sniffs magic bytes, caps
 * at 512 KB and answers a specific 400 for each ("unsupported image format",
 * "image larger than 512 KB"). Re-expressing those as zod constraints would
 * replace messages the UI shows verbatim with a generic validation error, so
 * the body declares a string and the guards stay where they are.
 */
const { z } = require('zod');

const ErrorResponse = z.object({ error: z.string() })
  .describe('Error envelope: {"error": "message"}.');

const OrgAvatarUploadBody = z.object({
  data: z.string().describe(
    'The image as base64, or a `data:<mime>;base64,` URI as a browser FileReader produces. '
    + 'PNG, JPEG, WebP or ICO, up to 512 KB. The declared type is ignored — the bytes are '
    + 'sniffed, so an SVG is refused whatever it calls itself.'),
});

const OrgAvatarResponse = z.object({
  name: z.string().describe('The organisation name the initials are derived from.'),
  initials: z.string().describe('One or two characters. Never empty — a name with no letters gives "?".'),
  color: z.string().describe('Hex colour derived from the organisation id, stable across renames.'),
  url: z.string().nullable().describe(
    'Path to the uploaded image, cache-busted with `?v=`. `null` means the organisation has '
    + 'uploaded nothing — which is not a missing value: initials on `color` ARE the default.'),
  mime: z.string().nullable(),
  bytes: z.number().int().nullable(),
});

const OrgAvatarParam = z.object({
  orgId: z.string().describe('The organisation uuid.'),
});

// The avatar endpoint answers BYTES, not JSON. The registrar's escape hatch
// (a handler that writes the response and returns undefined) skips response
// validation, so these two exist to describe the endpoint in the spec rather
// than to check anything at runtime.
const OrgAvatarBinary = z.string()
  .describe('The image bytes, served as the sniffed content type (PNG/JPEG/WebP/ICO).');
const NotFoundText = z.string()
  .describe('`not found` — the organisation has uploaded no avatar. Its default is initials, '
    + 'derived by the caller rather than rendered here.');

/* ── Host inventory (agent >= 0.6.0) ───────────────────────────────────── */

const AgentIdParam = z.object({ id: z.string().regex(/^\d+$/).describe('Agent id.') });

const InventoryQuery = z.object({
  q: z.string().max(200).optional().describe('Only packages whose name contains this text (case-insensitive).'),
}).loose();

const InventoryResponse = z.object({
  inventory: z.object({
    ts: z.number().describe('When the agent last reported, epoch ms.'),
    os: z.object({
      id: z.string().nullable(), versionId: z.string().nullable(), name: z.string().nullable(),
      kernel: z.string().nullable(), arch: z.string().nullable(),
    }).nullable(),
    ports: z.array(z.object({
      proto: z.string(), addr: z.string(), port: z.number().int(), process: z.string().nullable(),
    })).nullable().describe('Listening sockets. null = not known (the host has no way to list them), not "none".'),
    services: z.array(z.string()).nullable().describe('Running systemd services. null = not known.'),
    packageManager: z.string().nullable(),
    packageCount: z.number().int().nullable(),
    packages: z.array(z.object({ name: z.string(), version: z.string() })).nullable()
      .describe('Installed packages, filtered by `q`. null = not known.'),
  }).nullable().describe('null = this agent has never reported an inventory (older than 0.6.0, or --no-inventory).'),
});

const InventoryChangesQuery = z.object({
  days: z.string().optional().describe('Look-back window in days, 1-90. Default 7.'),
}).loose();

const InventoryChangesResponse = z.array(z.object({
  ts: z.number(),
  kind: z.string().describe('port_opened | port_closed | package_added | package_removed | package_changed | '
    + 'service_started | service_stopped | os_changed'),
  name: z.string(),
  oldValue: z.string().nullable(),
  newValue: z.string().nullable(),
})).describe('Differences between consecutive inventory snapshots, newest first. Kept 90 days.');

const InventorySearchQuery = z.object({
  package: z.string().max(200).optional().describe('Substring of a package name (case-insensitive).'),
  port: z.string().optional().describe('A listening port number.'),
}).loose();

const InventorySearchResponse = z.object({
  matches: z.array(z.object({
    agentId: z.number(), agent: z.string(), kind: z.enum(['package', 'port']),
    name: z.string().describe('Package name, or proto/addr:port for a listener.'),
    version: z.string().nullable().describe('Package version, or the listening process for a port.'),
  })),
  truncated: z.boolean(),
}).describe('Which of the organisation\'s hosts have a package or listen on a port. Empty when neither is given.');

const ExposureQuery = z.object({
  all: z.string().optional().describe('`1` to include ports that were checked and found closed.'),
}).loose();

const ExposureResponse = z.object({
  enabled: z.boolean().describe('Whether the outside-in check runs for this organisation.'),
  allowedPorts: z.array(z.number().int()).describe('Ports that may be reachable on every host (default 22, 80, 443).'),
  ports: z.array(z.object({
    agentId: z.number(), agent: z.string(), port: z.number().int(), process: z.string().nullable(),
    open: z.boolean().describe('A TCP connect from the OpsCat server succeeded.'),
    openOn: z.array(z.string()).describe('The host addresses the port answered on.'),
    allowed: z.boolean().describe('On the organisation\'s or the host\'s allowed list — open and not allowed is the finding.'),
    checkedAt: z.number(), firstOpenAt: z.number().nullable(),
  })),
}).describe('Which listening TCP ports of the organisation\'s hosts answer from the internet. Hosts are checked '
  + 'every 6 hours; a host with an agent older than 0.7.0 is absent.');

module.exports = {
  ExposureQuery, ExposureResponse,
  AgentIdParam, InventoryQuery, InventoryResponse, InventoryChangesQuery, InventoryChangesResponse,
  InventorySearchQuery, InventorySearchResponse,
  ErrorResponse, OrgAvatarUploadBody, OrgAvatarResponse, OrgAvatarParam,
  OrgAvatarBinary, NotFoundText,
};
