import type { PoolClient } from 'pg';
import { emailDomainOf } from '../internal/email-domain.js';
import { ScimError } from './errors.js';
import { parseFilter } from './filter.js';
import {
  addressesOf,
  applyUserPatch,
  applyUserReplace,
  attributesOf,
  displayNameOf,
  parsePatch,
  type UserAttributes,
  type UserState,
} from './model.js';
import { listResponse, USER_SCHEMA } from './schemas.js';
import type { ScimConnectionContext, ScimProvider } from './types.js';

/** Everything one SCIM request works with, inside its transaction. */
export interface RequestContext {
  db: PoolClient;
  connectionId: number;
  tenantId: number;
  authDomainId: number;
  /** Absolute URL of the endpoint, for meta.location. */
  baseUrl: string;
  provider: ScimProvider;
  maxPageSize: number;
  maxMembersPerRequest: number;
}

export function providerContext(ctx: RequestContext): ScimConnectionContext {
  return { db: ctx.db, tenantId: ctx.tenantId, connectionId: ctx.connectionId, authDomainId: ctx.authDomainId };
}

// The people a connection can see (contract 4), as a FROM … WHERE over
// `users u`, with `l` the connection's own link. $1 is the connection, $2 its
// tenant. A connection sees the people it manages, and the unmanaged people it
// could adopt: a live address at a domain it governs and a live role in its
// tenant. Deactivated people are included. RLS bounds all of it to the tenant.
export const VISIBLE_USERS = `
  FROM users u
  LEFT JOIN scim_user_links l
    ON l.user_id = u.user_id AND l.scim_connection_id = $1 AND l.deleted_at IS NULL
  WHERE u.kind = 'human'
    AND (l.scim_user_link_id IS NOT NULL
         OR (auth_scim_managing_connection(u.user_id) IS NULL
             AND EXISTS (SELECT 1 FROM user_roles ur
                         WHERE ur.user_id = u.user_id AND ur.tenant_id = $2 AND ur.deleted_at IS NULL)
             AND EXISTS (SELECT 1 FROM user_communication_methods m
                         JOIN communication_channels cc
                           ON cc.communication_channel_id = m.communication_channel_id AND cc.name = 'email'
                         WHERE m.user_id = u.user_id AND m.deleted_at IS NULL
                           AND auth_scim_governs($1, substring(m.code FROM '@([^@]*)$')))))
`;

const USER_COLUMNS = `
  u.user_id                              AS "userId",
  u.name                                 AS "name",
  u.deleted_at IS NULL AND l.deactivated_at IS NULL AS "active",
  u.created_at                           AS "created",
  GREATEST(u.updated_at, l.updated_at)   AS "lastModified",
  l.scim_user_link_id IS NOT NULL        AS "managed",
  l.external_id                          AS "externalId",
  l.attributes                           AS "attributes"
`;

// bigint ids arrive from pg as strings.
function toUserRow(raw: UserRow & { userId: number | string }): UserRow {
  return { ...raw, userId: Number(raw.userId) };
}

interface UserRow {
  userId: number;
  name: string | null;
  active: boolean;
  created: Date;
  lastModified: Date;
  managed: boolean;
  externalId: string | null;
  attributes: UserAttributes | null;
}

const GOVERNED_ADDRESSES = `
  SELECT m.user_id AS "userId", m.code
  FROM user_communication_methods m
  JOIN communication_channels cc
    ON cc.communication_channel_id = m.communication_channel_id AND cc.name = 'email'
  WHERE m.user_id = ANY($2::bigint[])
    AND m.deleted_at IS NULL
    AND auth_scim_governs($1, substring(m.code FROM '@([^@]*)$'))
  ORDER BY m.user_communication_method_id
`;

const USER_GROUPS = `
  SELECT gm.user_id AS "userId", g.scim_group_id AS "groupId", g.display_name AS "displayName"
  FROM scim_group_members gm
  JOIN scim_groups g
    ON g.scim_group_id = gm.scim_group_id AND g.scim_connection_id = $1 AND g.deleted_at IS NULL
  WHERE gm.user_id = ANY($2::bigint[]) AND gm.deleted_at IS NULL
  ORDER BY g.scim_group_id
`;

const NOT_GOVERNED =
  'must be an email address at a domain your organization has verified in this application, and that no other organization has verified. ' +
  'If your identity provider sends a user principal name at another domain (such as onmicrosoft.com), map userName from the mail attribute instead.';

/** A person the connection can see, with what's needed to answer or change them. */
interface LoadedUser {
  row: UserRow;
  /** Live sign-in addresses at the domains the connection governs. */
  addresses: string[];
  groups: { groupId: number; displayName: string }[];
}

async function loadUsers(ctx: RequestContext, rows: UserRow[]): Promise<LoadedUser[]> {
  if (rows.length === 0) return [];
  const ids = rows.map((r) => r.userId);
  const [addresses, groups] = await Promise.all([
    ctx.db.query<{ userId: string; code: string }>(GOVERNED_ADDRESSES, [ctx.connectionId, ids]),
    ctx.db.query<{ userId: string; groupId: string; displayName: string }>(USER_GROUPS, [ctx.connectionId, ids]),
  ]);
  return rows.map((row) => ({
    row,
    addresses: addresses.rows.filter((a) => Number(a.userId) === row.userId).map((a) => a.code),
    groups: groups.rows
      .filter((g) => Number(g.userId) === row.userId)
      .map((g) => ({ groupId: Number(g.groupId), displayName: g.displayName })),
  }));
}

function parseId(id: string): number | null {
  return /^[1-9]\d{0,17}$/.test(id) ? Number(id) : null;
}

async function findUser(ctx: RequestContext, id: string): Promise<LoadedUser | null> {
  const userId = parseId(id);
  if (userId === null) return null;
  const { rows } = await ctx.db.query<UserRow>(`SELECT ${USER_COLUMNS} ${VISIBLE_USERS} AND u.user_id = $3`, [
    ctx.connectionId,
    ctx.tenantId,
    userId,
  ]);
  const [user] = await loadUsers(ctx, rows.map(toUserRow));
  return user ?? null;
}

async function requireUser(ctx: RequestContext, id: string): Promise<LoadedUser> {
  const user = await findUser(ctx, id);
  if (!user) throw new ScimError(404, `User ${id} not found.`);
  return user;
}

/** The user as the IdP should read it back: what it sent, or, before its first
 *  write, what the application holds. */
function stateOf(user: LoadedUser): UserState {
  const { row } = user;
  if (row.managed) {
    return { ...(row.attributes ?? {}), externalId: row.externalId, active: row.active };
  }
  const state: UserState = { active: row.active, externalId: null };
  if (user.addresses[0]) state.userName = user.addresses[0];
  if (row.name) state.displayName = row.name;
  if (user.addresses.length > 0) {
    state.emails = user.addresses.map((value, i) => ({ value, type: 'work', primary: i === 0 }));
  }
  return state;
}

function resource(ctx: RequestContext, user: LoadedUser): object {
  const state = stateOf(user);
  const { row } = user;
  return {
    schemas: [USER_SCHEMA],
    id: String(row.userId),
    ...(state.externalId ? { externalId: state.externalId } : {}),
    ...(state.userName !== undefined ? { userName: state.userName } : {}),
    ...(state.name !== undefined ? { name: state.name } : {}),
    ...(state.displayName !== undefined ? { displayName: state.displayName } : {}),
    ...(state.emails !== undefined ? { emails: state.emails } : {}),
    active: row.active,
    groups: user.groups.map((g) => ({
      value: String(g.groupId),
      display: g.displayName,
      $ref: `${ctx.baseUrl}/Groups/${g.groupId}`,
    })),
    meta: {
      resourceType: 'User',
      created: row.created.toISOString(),
      lastModified: row.lastModified.toISOString(),
      location: `${ctx.baseUrl}/Users/${row.userId}`,
    },
  };
}

async function governs(ctx: RequestContext, address: string): Promise<boolean> {
  const domain = emailDomainOf(address);
  if (!domain || !address.slice(0, address.lastIndexOf('@'))) return false;
  const { rows } = await ctx.db.query<{ ok: boolean }>(`SELECT auth_scim_governs($1, $2) AS ok`, [
    ctx.connectionId,
    domain,
  ]);
  return rows[0]?.ok === true;
}

/** Refuse an address someone else already signs in with (contract 4). */
async function assertAddressFree(ctx: RequestContext, address: string, exceptUserId: number | null): Promise<void> {
  const { rows } = await ctx.db.query<{ used: boolean }>(`SELECT auth_scim_address_in_use($1, $2) AS used`, [
    address,
    exceptUserId,
  ]);
  if (!rows[0]?.used) return;
  const visible = await ctx.db.query<{ userId: string }>(
    `SELECT u.user_id AS "userId" ${VISIBLE_USERS}
       AND u.user_id IS DISTINCT FROM $4
       AND EXISTS (SELECT 1 FROM user_communication_methods m
                   JOIN communication_channels cc
                     ON cc.communication_channel_id = m.communication_channel_id AND cc.name = 'email'
                   WHERE m.user_id = u.user_id AND m.deleted_at IS NULL AND lower(m.code) = lower($3))
     LIMIT 1`,
    [ctx.connectionId, ctx.tenantId, address, exceptUserId],
  );
  const owner = visible.rows[0];
  if (owner) {
    throw new ScimError(409, `${address} is already the address of another User (id ${owner.userId}).`, 'uniqueness');
  }
  throw new ScimError(
    409,
    `${address} already belongs to an account this connection cannot see. ` +
      "If it is someone in your organization whose access in this application is through another organization, ask the application's administrator to link them.",
    'uniqueness',
  );
}

async function setActive(ctx: RequestContext, userId: number, active: boolean): Promise<void> {
  const { rows } = await ctx.db.query<{ changed: boolean }>(`SELECT auth_scim_set_active($1, $2) AS changed`, [
    userId,
    active,
  ]);
  if (active && rows[0]?.changed) await ctx.provider.userReactivated?.({ ...providerContext(ctx), userId });
}

/** The people among `userIds` the connection has not turned off in its tenant. */
export async function turnedOn(ctx: RequestContext, userIds: number[]): Promise<Set<number>> {
  if (userIds.length === 0) return new Set();
  const { rows } = await ctx.db.query<{ id: string }>(
    `SELECT x AS id FROM unnest($2::bigint[]) AS x
     WHERE NOT EXISTS (SELECT 1 FROM scim_user_links l
                       WHERE l.user_id = x AND l.scim_connection_id = $1
                         AND l.deleted_at IS NULL AND l.deactivated_at IS NOT NULL)`,
    [ctx.connectionId, userIds],
  );
  return new Set(rows.map((r) => Number(r.id)));
}

async function claim(ctx: RequestContext, userId: number, state: UserState): Promise<void> {
  await ctx.db.query(`SELECT auth_scim_claim_user($1, $2, $3)`, [
    userId,
    state.externalId ?? null,
    JSON.stringify(attributesOf(state)),
  ]);
}

/**
 * Write a user's next state: create or adopt them, then their name, sign-in
 * addresses and active state. `current` is null for a create.
 */
async function save(ctx: RequestContext, current: LoadedUser | null, next: UserState): Promise<number> {
  const userName = next.userName;
  if (!userName) throw new ScimError(400, 'userName is required.', 'invalidValue');
  // Contract 2: refuse an address the connection does not govern, before any lookup.
  if (!(await governs(ctx, userName))) throw new ScimError(400, `userName ${userName} ${NOT_GOVERNED}`, 'invalidValue');

  // Sign-in addresses: every address sent at a governed domain (contract 12).
  // Others stay SCIM attributes only (contract 3).
  const desired: string[] = [];
  for (const address of addressesOf(next)) {
    if (address === userName || (await governs(ctx, address))) desired.push(address);
  }
  const held = new Set((current?.addresses ?? []).map((a) => a.toLowerCase()));
  const toAdd = desired.filter((a) => !held.has(a.toLowerCase()));
  for (const address of toAdd) await assertAddressFree(ctx, address, current?.row.userId ?? null);

  const name = displayNameOf(next);

  if (!current) {
    const { rows } = await ctx.db.query<{ userId: string }>(`SELECT auth_scim_create_user($1, $2) AS "userId"`, [
      name,
      desired,
    ]);
    const userId = Number(rows[0]!.userId);
    await claim(ctx, userId, next);
    return userId;
  }

  const userId = current.row.userId;
  // The first write claims the person (contract 6); after that the IdP owns
  // their name, governed addresses and active state (contract 7).
  if (!current.row.managed) {
    await claim(ctx, userId, next);
  } else {
    await ctx.db.query(
      `UPDATE scim_user_links SET external_id = $3, attributes = $4
       WHERE user_id = $1 AND scim_connection_id = $2 AND deleted_at IS NULL`,
      [userId, ctx.connectionId, next.externalId ?? null, JSON.stringify(attributesOf(next))],
    );
  }

  if (name !== null && name !== current.row.name) {
    await ctx.db.query(`UPDATE users SET name = $2 WHERE user_id = $1`, [userId, name]);
  }

  if (toAdd.length > 0) {
    await ctx.db.query(
      `INSERT INTO user_communication_methods (user_id, communication_channel_id, code)
       SELECT $1, cc.communication_channel_id, a
       FROM unnest($2::text[]) AS a
       CROSS JOIN communication_channels cc
       WHERE cc.name = 'email' AND cc.deleted_at IS NULL`,
      [userId, toAdd],
    );
  }

  // Retire only what the client sent before and no longer sends, so an
  // address set by hand survives adoption (contract 10).
  const sentBefore = current.row.managed ? addressesOf(current.row.attributes ?? {}) : [];
  const keep = new Set(desired.map((a) => a.toLowerCase()));
  const toRetire = sentBefore.map((a) => a.toLowerCase()).filter((a) => held.has(a) && !keep.has(a));
  if (toRetire.length > 0) {
    await ctx.db.query(
      `UPDATE user_communication_methods m SET deleted_at = now()
       FROM communication_channels cc
       WHERE cc.communication_channel_id = m.communication_channel_id AND cc.name = 'email'
         AND m.user_id = $1 AND m.deleted_at IS NULL AND lower(m.code) = ANY($2::text[])`,
      [userId, toRetire],
    );
  }

  if (next.active !== undefined && next.active !== current.row.active) await setActive(ctx, userId, next.active);
  return userId;
}

async function respondWith(ctx: RequestContext, userId: number): Promise<object> {
  const user = await findUser(ctx, String(userId));
  // A write that leaves the person invisible (e.g. their last governed address
  // retired) has nothing to read back; that is a client error, and rolls back.
  if (!user)
    throw new ScimError(
      400,
      'That change would leave the User with no address this connection governs.',
      'invalidValue',
    );
  return resource(ctx, user);
}

// ---------------------------------------------------------------------------
// Operations

export async function getUser(ctx: RequestContext, id: string): Promise<object> {
  return resource(ctx, await requireUser(ctx, id));
}

// Entra's form when an admin matches people on their work email, and the plain one.
const EMAIL_FILTERS = ['emails.value', 'emails[type eq "work"].value'];

export async function listUsers(ctx: RequestContext, params: URLSearchParams): Promise<object> {
  const { startIndex, count } = paging(params, ctx.maxPageSize);
  const where: string[] = [];
  const values: unknown[] = [ctx.connectionId, ctx.tenantId];
  const filter = params.get('filter');
  if (filter) {
    for (const clause of parseFilter(filter, ['userName', 'externalId', ...EMAIL_FILTERS])) {
      if (EMAIL_FILTERS.includes(clause.attribute)) {
        values.push(clause.value);
        const p = `$${values.length}`;
        where.push(`(EXISTS (SELECT 1 FROM user_communication_methods m
                             JOIN communication_channels cc
                               ON cc.communication_channel_id = m.communication_channel_id AND cc.name = 'email'
                             WHERE m.user_id = u.user_id AND m.deleted_at IS NULL AND lower(m.code) = lower(${p}))
                     OR EXISTS (SELECT 1 FROM jsonb_array_elements(coalesce(l.attributes -> 'emails', '[]'::jsonb)) e
                                WHERE lower(e ->> 'value') = lower(${p})))`);
      } else if (clause.attribute === 'userName') {
        // Contract 2: an address outside the governed domains matches nobody, without a lookup.
        if (!(await governs(ctx, clause.value))) return listResponse([], 0, startIndex);
        values.push(clause.value);
        const p = `$${values.length}`;
        where.push(`(CASE WHEN l.scim_user_link_id IS NOT NULL
                       THEN lower(l.attributes ->> 'userName') = lower(${p})
                       ELSE EXISTS (SELECT 1 FROM user_communication_methods m
                                    JOIN communication_channels cc
                                      ON cc.communication_channel_id = m.communication_channel_id AND cc.name = 'email'
                                    WHERE m.user_id = u.user_id AND m.deleted_at IS NULL
                                      AND lower(m.code) = lower(${p}))
                     END)`);
      } else {
        values.push(clause.value);
        where.push(`l.external_id = $${values.length}`);
      }
    }
  }
  const conditions = where.map((w) => ` AND ${w}`).join('');
  const total = await ctx.db.query<{ n: number }>(`SELECT count(*)::int AS n ${VISIBLE_USERS}${conditions}`, values);
  const page = await ctx.db.query<UserRow>(
    `SELECT ${USER_COLUMNS} ${VISIBLE_USERS}${conditions}
     ORDER BY u.user_id OFFSET $${values.length + 1} LIMIT $${values.length + 2}`,
    [...values, startIndex - 1, count],
  );
  const users = await loadUsers(ctx, page.rows.map(toUserRow));
  return listResponse(
    users.map((u) => resource(ctx, u)),
    total.rows[0]!.n,
    startIndex,
  );
}

export async function createUser(ctx: RequestContext, body: unknown): Promise<object> {
  const next = applyUserReplace({ active: true }, body);
  const existing = await adoptable(ctx, next);
  if (existing) {
    const current = await requireUser(ctx, String(existing));
    return respondWith(ctx, await save(ctx, current, applyUserReplace(stateOf(current), body)));
  }
  const userId = await save(ctx, null, next);
  await ctx.provider.userCreated({ ...providerContext(ctx), userId });
  // After the provider, so access it gives at creation is withdrawn with the rest (contract 8).
  if (next.active === false) await setActive(ctx, userId, false);
  return respondWith(ctx, userId);
}

/**
 * The one unmanaged person a create's governed addresses already belong to,
 * whom the create adopts instead (contract 6), or null to create someone new.
 */
async function adoptable(ctx: RequestContext, next: UserState): Promise<number | null> {
  if (!next.userName || !(await governs(ctx, next.userName))) return null;
  const addresses: string[] = [];
  for (const address of addressesOf(next)) {
    if (address === next.userName || (await governs(ctx, address))) addresses.push(address.toLowerCase());
  }
  const { rows } = await ctx.db.query<{ userId: string; managed: boolean }>(
    `SELECT u.user_id AS "userId", l.scim_user_link_id IS NOT NULL AS managed ${VISIBLE_USERS}
       AND EXISTS (SELECT 1 FROM user_communication_methods m
                   JOIN communication_channels cc
                     ON cc.communication_channel_id = m.communication_channel_id AND cc.name = 'email'
                   WHERE m.user_id = u.user_id AND m.deleted_at IS NULL AND lower(m.code) = ANY($3::text[]))
     ORDER BY u.user_id`,
    [ctx.connectionId, ctx.tenantId, addresses],
  );
  if (rows.length > 1) {
    throw new ScimError(
      409,
      `These addresses belong to different Users (ids ${rows.map((r) => r.userId).join(', ')}). Send the addresses of one person.`,
      'uniqueness',
    );
  }
  const only = rows[0];
  return only && !only.managed ? Number(only.userId) : null;
}

export async function replaceUser(ctx: RequestContext, id: string, body: unknown): Promise<object> {
  const current = await requireUser(ctx, id);
  const next = applyUserReplace(stateOf(current), body);
  return respondWith(ctx, await save(ctx, current, next));
}

export async function patchUser(ctx: RequestContext, id: string, body: unknown): Promise<object> {
  const current = await requireUser(ctx, id);
  const next = applyUserPatch(stateOf(current), parsePatch(body));
  return respondWith(ctx, await save(ctx, current, next));
}

/**
 * The identity is gone (contract 9): out of its groups, its governed addresses
 * retired, deactivated with every session ended, and no longer managed. No row
 * is deleted. The address can then be provisioned again as a new person.
 */
export async function deleteUser(ctx: RequestContext, id: string): Promise<void> {
  const current = await requireUser(ctx, id);
  const userId = current.row.userId;
  if (!current.row.managed) await claim(ctx, userId, stateOf(current));

  const on = (await turnedOn(ctx, [userId])).has(userId);
  for (const group of current.groups) {
    await ctx.db.query(
      `UPDATE scim_group_members SET deleted_at = now()
       WHERE scim_group_id = $1 AND user_id = $2 AND deleted_at IS NULL`,
      [group.groupId, userId],
    );
    if (!on) continue;
    await ctx.provider.membershipChanged({
      ...providerContext(ctx),
      groupId: group.groupId,
      displayName: group.displayName,
      added: [],
      removed: [userId],
    });
  }

  await ctx.db.query(
    `UPDATE user_communication_methods m SET deleted_at = now()
     FROM communication_channels cc
     WHERE cc.communication_channel_id = m.communication_channel_id AND cc.name = 'email'
       AND m.user_id = $1 AND m.deleted_at IS NULL
       AND auth_scim_governs($2, substring(m.code FROM '@([^@]*)$'))`,
    [userId, ctx.connectionId],
  );
  await setActive(ctx, userId, false);
  await ctx.db.query(
    `UPDATE scim_user_links SET deleted_at = now()
     WHERE user_id = $1 AND scim_connection_id = $2 AND deleted_at IS NULL`,
    [userId, ctx.connectionId],
  );
}

/** `startIndex` (1-based) and `count`, as integers, bounded by the server's maximum. */
export function paging(params: URLSearchParams, maxPageSize: number): { startIndex: number; count: number } {
  const start = Number.parseInt(params.get('startIndex') ?? '', 10);
  const count = Number.parseInt(params.get('count') ?? '', 10);
  return {
    startIndex: Number.isFinite(start) && start >= 1 ? start : 1,
    count: Number.isFinite(count) ? Math.min(Math.max(count, 0), maxPageSize) : maxPageSize,
  };
}

/** Which visible users, of the ids given, exist; the rest the connection cannot see. */
export async function visibleUserIds(ctx: RequestContext, ids: number[]): Promise<Set<number>> {
  if (ids.length === 0) return new Set();
  const { rows } = await ctx.db.query<{ userId: string }>(
    `SELECT u.user_id AS "userId" ${VISIBLE_USERS} AND u.user_id = ANY($3::bigint[])`,
    [ctx.connectionId, ctx.tenantId, ids],
  );
  return new Set(rows.map((r) => Number(r.userId)));
}
