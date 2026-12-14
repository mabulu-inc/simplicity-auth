import { ScimError } from './errors.js';
import { parseFilter } from './filter.js';
import { applyGroupPatch, applyGroupReplace, parsePatch, type GroupState } from './model.js';
import { GROUP_SCHEMA, listResponse } from './schemas.js';
import { paging, providerContext, turnedOn, visibleUserIds, type RequestContext } from './users.js';

interface GroupRow {
  groupId: number;
  displayName: string;
  externalId: string | null;
  created: Date;
  lastModified: Date;
}

const GROUP_COLUMNS = `
  g.scim_group_id AS "groupId",
  g.display_name  AS "displayName",
  g.external_id   AS "externalId",
  g.created_at    AS "created",
  g.updated_at    AS "lastModified"
`;

// RLS already limits a principal to its own connection's groups; the explicit
// condition keeps the query honest about it.
const GROUPS = `FROM scim_groups g WHERE g.scim_connection_id = $1 AND g.deleted_at IS NULL`;

interface LoadedGroup {
  row: GroupRow;
  members: { userId: number; name: string | null }[];
}

function toGroupRow(raw: GroupRow & { groupId: number | string }): GroupRow {
  return { ...raw, groupId: Number(raw.groupId) };
}

async function loadMembers(ctx: RequestContext, rows: GroupRow[]): Promise<LoadedGroup[]> {
  if (rows.length === 0) return [];
  const { rows: members } = await ctx.db.query<{ groupId: string; userId: string; name: string | null }>(
    `SELECT gm.scim_group_id AS "groupId", gm.user_id AS "userId", u.name
     FROM scim_group_members gm
     LEFT JOIN users u ON u.user_id = gm.user_id
     WHERE gm.scim_group_id = ANY($1::bigint[]) AND gm.deleted_at IS NULL
     ORDER BY gm.user_id`,
    [rows.map((r) => r.groupId)],
  );
  return rows.map((row) => ({
    row,
    members: members
      .filter((m) => Number(m.groupId) === row.groupId)
      .map((m) => ({ userId: Number(m.userId), name: m.name })),
  }));
}

function parseId(id: string): number | null {
  return /^[1-9]\d{0,17}$/.test(id) ? Number(id) : null;
}

async function requireGroup(ctx: RequestContext, id: string): Promise<LoadedGroup> {
  const groupId = parseId(id);
  const { rows } =
    groupId === null
      ? { rows: [] }
      : await ctx.db.query<GroupRow>(`SELECT ${GROUP_COLUMNS} ${GROUPS} AND g.scim_group_id = $2`, [
          ctx.connectionId,
          groupId,
        ]);
  const [group] = await loadMembers(ctx, rows.map(toGroupRow));
  if (!group) throw new ScimError(404, `Group ${id} not found.`);
  return group;
}

function resource(ctx: RequestContext, group: LoadedGroup, withMembers = true): object {
  const { row } = group;
  return {
    schemas: [GROUP_SCHEMA],
    id: String(row.groupId),
    displayName: row.displayName,
    ...(row.externalId ? { externalId: row.externalId } : {}),
    ...(withMembers
      ? {
          members: group.members.map((m) => ({
            value: String(m.userId),
            ...(m.name ? { display: m.name } : {}),
            $ref: `${ctx.baseUrl}/Users/${m.userId}`,
          })),
        }
      : {}),
    meta: {
      resourceType: 'Group',
      created: row.created.toISOString(),
      lastModified: row.lastModified.toISOString(),
      location: `${ctx.baseUrl}/Groups/${row.groupId}`,
    },
  };
}

function stateOf(group: LoadedGroup): GroupState {
  return {
    displayName: group.row.displayName,
    externalId: group.row.externalId,
    members: group.members.map((m) => String(m.userId)),
  };
}

/**
 * The member ids a group will hold. Members it gains must be people the
 * connection can see; anything else is refused, not skipped. Members it
 * already holds are kept even if they have since left the connection's view,
 * so a request that only adds or removes others is not refused over them.
 */
async function memberIds(ctx: RequestContext, members: string[], current: Set<number>): Promise<number[]> {
  if (members.length > ctx.maxMembersPerRequest) {
    throw new ScimError(
      400,
      `A group may name at most ${ctx.maxMembersPerRequest} members in one request.`,
      'invalidValue',
    );
  }
  const parsed = members.map((m) => ({ raw: m, id: parseId(m) }));
  const joining = parsed.flatMap((p) => (p.id !== null && !current.has(p.id) ? [p.id] : []));
  const visible = await visibleUserIds(ctx, joining);
  const unknown = parsed.filter((p) => p.id === null || (!current.has(p.id) && !visible.has(p.id))).map((p) => p.raw);
  if (unknown.length > 0) {
    throw new ScimError(
      400,
      `These members are not Users this connection can see: ${unknown.slice(0, 20).join(', ')}${unknown.length > 20 ? ', …' : ''}.`,
      'invalidValue',
    );
  }
  return parsed.map((p) => p.id!);
}

async function assertNameFree(ctx: RequestContext, displayName: string, exceptGroupId: number | null): Promise<void> {
  const { rows } = await ctx.db.query(
    `SELECT 1 ${GROUPS} AND lower(g.display_name) = lower($2) AND g.scim_group_id IS DISTINCT FROM $3 LIMIT 1`,
    [ctx.connectionId, displayName, exceptGroupId],
  );
  if (rows.length > 0) throw new ScimError(409, `A group named ${displayName} already exists.`, 'uniqueness');
}

async function changeMembers(
  ctx: RequestContext,
  groupId: number,
  displayName: string,
  added: number[],
  removed: number[],
): Promise<void> {
  if (added.length > 0) {
    await ctx.db.query(
      `INSERT INTO scim_group_members (scim_group_id, user_id)
       SELECT $1, a FROM unnest($2::bigint[]) AS a`,
      [groupId, added],
    );
  }
  if (removed.length > 0) {
    await ctx.db.query(
      `UPDATE scim_group_members SET deleted_at = now()
       WHERE scim_group_id = $1 AND user_id = ANY($2::bigint[]) AND deleted_at IS NULL`,
      [groupId, removed],
    );
  }
  // A person turned off in the tenant gets no access through a group (contract 8).
  const on = await turnedOn(ctx, [...added, ...removed]);
  const addedOn = added.filter((id) => on.has(id));
  const removedOn = removed.filter((id) => on.has(id));
  if (addedOn.length > 0 || removedOn.length > 0) {
    await ctx.provider.membershipChanged({
      ...providerContext(ctx),
      groupId,
      displayName,
      added: addedOn,
      removed: removedOn,
    });
  }
}

async function save(ctx: RequestContext, current: LoadedGroup, next: GroupState): Promise<void> {
  const groupId = current.row.groupId;
  const displayName = next.displayName ?? current.row.displayName;
  if (displayName.toLowerCase() !== current.row.displayName.toLowerCase()) {
    await assertNameFree(ctx, displayName, groupId);
  }
  if (displayName !== current.row.displayName || (next.externalId ?? null) !== current.row.externalId) {
    await ctx.db.query(`UPDATE scim_groups SET display_name = $2, external_id = $3 WHERE scim_group_id = $1`, [
      groupId,
      displayName,
      next.externalId ?? null,
    ]);
  }
  const before = new Set(current.members.map((m) => m.userId));
  const after = await memberIds(ctx, next.members, before);
  const afterSet = new Set(after);
  await changeMembers(
    ctx,
    groupId,
    displayName,
    after.filter((id) => !before.has(id)),
    [...before].filter((id) => !afterSet.has(id)),
  );
}

// ---------------------------------------------------------------------------
// Operations

export async function getGroup(ctx: RequestContext, id: string, params: URLSearchParams): Promise<object> {
  return resource(ctx, await requireGroup(ctx, id), !excludesMembers(params));
}

/** Entra reads groups with excludedAttributes=members. */
function excludesMembers(params: URLSearchParams): boolean {
  const excluded = params.get('excludedAttributes') ?? '';
  return excluded.split(',').some((a) => a.trim().toLowerCase() === 'members');
}

export async function listGroups(ctx: RequestContext, params: URLSearchParams): Promise<object> {
  const { startIndex, count } = paging(params, ctx.maxPageSize);
  const values: unknown[] = [ctx.connectionId];
  const where: string[] = [];
  const filter = params.get('filter');
  if (filter) {
    for (const clause of parseFilter(filter, ['displayName', 'externalId'])) {
      values.push(clause.value);
      where.push(
        clause.attribute === 'displayName'
          ? `lower(g.display_name) = lower($${values.length})`
          : `g.external_id = $${values.length}`,
      );
    }
  }
  const conditions = where.map((w) => ` AND ${w}`).join('');
  const total = await ctx.db.query<{ n: number }>(`SELECT count(*)::int AS n ${GROUPS}${conditions}`, values);
  const page = await ctx.db.query<GroupRow>(
    `SELECT ${GROUP_COLUMNS} ${GROUPS}${conditions}
     ORDER BY g.scim_group_id OFFSET $${values.length + 1} LIMIT $${values.length + 2}`,
    [...values, startIndex - 1, count],
  );
  const rows = page.rows.map(toGroupRow);
  const withMembers = !excludesMembers(params);
  const groups = withMembers ? await loadMembers(ctx, rows) : rows.map((row) => ({ row, members: [] }));
  return listResponse(
    groups.map((g) => resource(ctx, g, withMembers)),
    total.rows[0]!.n,
    startIndex,
  );
}

export async function createGroup(ctx: RequestContext, body: unknown): Promise<object> {
  const next = applyGroupReplace({ members: [] }, body);
  if (!next.displayName) throw new ScimError(400, 'displayName is required.', 'invalidValue');
  await assertNameFree(ctx, next.displayName, null);
  const members = await memberIds(ctx, next.members, new Set());
  const { rows } = await ctx.db.query<{ groupId: string }>(
    `INSERT INTO scim_groups (scim_connection_id, display_name, external_id)
     VALUES ($1, $2, $3) RETURNING scim_group_id AS "groupId"`,
    [ctx.connectionId, next.displayName, next.externalId ?? null],
  );
  const groupId = Number(rows[0]!.groupId);
  await changeMembers(ctx, groupId, next.displayName, members, []);
  return resource(ctx, await requireGroup(ctx, String(groupId)));
}

export async function replaceGroup(ctx: RequestContext, id: string, body: unknown): Promise<object> {
  const current = await requireGroup(ctx, id);
  await save(ctx, current, applyGroupReplace(stateOf(current), body));
  return resource(ctx, await requireGroup(ctx, id));
}

/** Answered with 204: Entra expects no body from a group PATCH. */
export async function patchGroup(ctx: RequestContext, id: string, body: unknown): Promise<void> {
  const current = await requireGroup(ctx, id);
  await save(ctx, current, applyGroupPatch(stateOf(current), parsePatch(body)));
}

export async function deleteGroup(ctx: RequestContext, id: string): Promise<void> {
  const current = await requireGroup(ctx, id);
  const groupId = current.row.groupId;
  await changeMembers(
    ctx,
    groupId,
    current.row.displayName,
    [],
    current.members.map((m) => m.userId),
  );
  await ctx.db.query(`UPDATE scim_groups SET deleted_at = now() WHERE scim_group_id = $1`, [groupId]);
}
