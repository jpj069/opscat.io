'use strict';
/* What "this organization may be served" means — in one place, with no
 * dependencies, so that the request guards (security.js) and the schedulers
 * (engine/*.js) can both ask without importing each other.
 *
 * `organizations.status` has three values (active, suspended, pending). Asking
 * "is it active?" fails closed for a state nobody has invented yet; comparing
 * against the literal 'suspended' served `pending` by default, in four guards.
 */

// For a guard that holds the organization row.
const orgUsable = (org) => !!org && org.status === 'active';

// The same predicate for a JOIN: `... JOIN organizations o ON o.id = x.org_id
// WHERE ${orgUsableSql('o')}`. A scheduler selects its work in SQL, and a
// suspended tenant's checks are requests we would keep sending for it.
const orgUsableSql = (alias) => `${alias}.status = 'active'`;

module.exports = { orgUsable, orgUsableSql };
