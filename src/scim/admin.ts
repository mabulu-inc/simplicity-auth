import { InvalidInputError } from '../errors.js';
import { generateToken, hashToken } from '../internal/hash-token.js';
import type { Queryable } from '../types.js';
import type { ScimGroupSummary, ScimProvider } from './types.js';

// The calls an app's admin screens make. Each takes the security admin's own
// RLS client (inside withSession), so the policies decide whose connections
// they reach. Reading connections, tokens, links and groups, and revoking a
// token (UPDATE scim_tokens SET deleted_at = now()), are plain queries the
// app makes against those tables.

/** The most live tokens one connection holds: enough to rotate without a failed sync. */
export const MAX_LIVE_SCIM_TOKENS = 2;

function requireId(value: number, name: string): void {
  if (!Number.isInteger(value) || value <= 0) throw new InvalidInputError(`${name} must be a positive integer`);
}

/**
 * Create the SCIM connection for an auth domain, with its own service
 * principal. Then issue it a token with {@link issueScimToken}. The caller must
 * hold `security` in the auth domain's tenant. One live connection per auth
 * domain.
 *
 * @returns The new connection's id.
 */
export async function createScimConnection(db: Queryable, authDomainId: number): Promise<number> {
  requireId(authDomainId, 'authDomainId');
  const { rows } = await db.query<{ id: string }>(`SELECT auth_scim_create_connection($1) AS id`, [authDomainId]);
  return Number(rows[0]!.id);
}

/**
 * Issue a bearer token for a connection, for the customer's IT admin to paste
 * into their identity provider. Returned once and stored only as a hash. A
 * connection holds at most {@link MAX_LIVE_SCIM_TOKENS} live tokens: issue the
 * new one, update the IdP, then revoke the old one.
 *
 * **Contract:** call inside a transaction (the client `withSession` gives
 * you): the limit is checked under a transaction-scoped lock.
 *
 * @throws {InvalidInputError} If the caller cannot see a live connection with
 *   that id, or it already holds the maximum.
 */
export async function issueScimToken(db: Queryable, connectionId: number): Promise<{ tokenId: number; token: string }> {
  requireId(connectionId, 'connectionId');
  await db.query(`SELECT pg_advisory_xact_lock(hashtext('scim_tokens'), $1::int)`, [connectionId % 2_147_483_647]);
  const { rows: connection } = await db.query(
    `SELECT 1 FROM scim_connections
     WHERE scim_connection_id = $1 AND deleted_at IS NULL AND auth_scim_connection_tenant(scim_connection_id) IS NOT NULL`,
    [connectionId],
  );
  if (connection.length === 0) throw new InvalidInputError(`No live SCIM connection ${connectionId}`);
  const { rows: live } = await db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM scim_tokens WHERE scim_connection_id = $1 AND deleted_at IS NULL`,
    [connectionId],
  );
  if (live[0]!.n >= MAX_LIVE_SCIM_TOKENS) {
    throw new InvalidInputError(
      `SCIM connection ${connectionId} already has ${MAX_LIVE_SCIM_TOKENS} live tokens; revoke one before issuing another`,
    );
  }
  const token = generateToken();
  const { rows } = await db.query<{ id: string }>(
    `INSERT INTO scim_tokens (scim_connection_id, token_hash) VALUES ($1, $2) RETURNING scim_token_id AS id`,
    [connectionId, hashToken(token)],
  );
  return { tokenId: Number(rows[0]!.id), token };
}

/**
 * Remove a SCIM connection. The app's provider first decides what becomes of
 * the access its groups gave; then the connection's tokens are revoked, its
 * groups ended and its principal retired. Its people stay as they are,
 * unmanaged: nobody is deactivated. The caller must hold `security` in the
 * connection's tenant. Call it inside a transaction, so a provider that
 * throws leaves everything in place.
 */
export async function removeScimConnection(
  db: Queryable,
  connectionId: number,
  provider: Pick<ScimProvider, 'connectionRemoved'>,
): Promise<void> {
  requireId(connectionId, 'connectionId');
  const { rows } = await db.query<{ tenantId: string; authDomainId: string }>(
    `SELECT ad.tenant_id AS "tenantId", ad.auth_domain_id AS "authDomainId"
     FROM scim_connections c
     JOIN auth_domains ad ON ad.auth_domain_id = c.auth_domain_id
     WHERE c.scim_connection_id = $1 AND c.deleted_at IS NULL`,
    [connectionId],
  );
  const connection = rows[0];
  if (!connection) throw new InvalidInputError(`No live SCIM connection ${connectionId}`);

  const { rows: groupRows } = await db.query<{ groupId: string; displayName: string; members: string[] }>(
    `SELECT g.scim_group_id AS "groupId", g.display_name AS "displayName",
            COALESCE(array_agg(m.user_id ORDER BY m.user_id) FILTER (WHERE m.user_id IS NOT NULL), '{}') AS members
     FROM scim_groups g
     LEFT JOIN scim_group_members m ON m.scim_group_id = g.scim_group_id AND m.deleted_at IS NULL
     WHERE g.scim_connection_id = $1 AND g.deleted_at IS NULL
     GROUP BY g.scim_group_id
     ORDER BY g.scim_group_id`,
    [connectionId],
  );
  const groups: ScimGroupSummary[] = groupRows.map((g) => ({
    groupId: Number(g.groupId),
    displayName: g.displayName,
    members: g.members.map(Number),
  }));

  await provider.connectionRemoved({
    db,
    tenantId: Number(connection.tenantId),
    connectionId,
    authDomainId: Number(connection.authDomainId),
    groups,
  });
  await db.query(`SELECT auth_scim_remove_connection($1)`, [connectionId]);
}
