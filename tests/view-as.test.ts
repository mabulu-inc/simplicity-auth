import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { createSession, validateSession, withSession } from '../src/index.js';
import { startTestDb, type TestDb } from './helpers/test-db.js';

let db: TestDb;
let appRls: pg.Pool;

async function makeUser(
  name: string,
  grants: [roleId: number, tenantId: number | null][],
): Promise<{ userId: number; ucm: number }> {
  const c = await db.pool.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.actor_id', $1, true)`, [String(db.ids.appInit)]);
    const u = await c.query<{ user_id: string }>(
      `INSERT INTO users (name, kind) VALUES ($1, 'human') RETURNING user_id`,
      [name],
    );
    const userId = Number(u.rows[0]!.user_id);
    const m = await c.query<{ id: string }>(
      `INSERT INTO user_communication_methods (user_id, communication_channel_id, code)
       VALUES ($1, $2, $3) RETURNING user_communication_method_id AS id`,
      [userId, db.ids.channels.email, `${name.toLowerCase()}@example.com`],
    );
    for (const [roleId, tenantId] of grants) {
      await c.query(`INSERT INTO user_roles (user_id, role_id, tenant_id) VALUES ($1, $2, $3)`, [
        userId,
        roleId,
        tenantId,
      ]);
    }
    await c.query('COMMIT');
    return { userId, ucm: Number(m.rows[0]!.id) };
  } catch (e) {
    await c.query('ROLLBACK');
    throw e;
  } finally {
    c.release();
  }
}

const tokenFor = async (ucm: number) =>
  (await createSession(db.pool, { userCommunicationMethodId: ucm, ttl: '1 hour' })).token;

const asSession = <T>(token: string, fn: (c: pg.PoolClient) => Promise<T>) => withSession(appRls, { token }, fn);

const startView = (token: string, userId: number, tenantId: number) =>
  asSession(token, (c) => c.query('SELECT auth_start_view($1, $2)', [userId, tenantId]));

const endView = (token: string) => asSession(token, (c) => c.query('SELECT auth_end_view()'));

const one = async <T>(token: string, sql: string, params: unknown[] = []): Promise<T> =>
  asSession(token, async (c) => Object.values((await c.query(sql, params)).rows[0] as object)[0] as T);

const visibleTenants = (token: string) =>
  asSession(token, async (c) =>
    (await c.query<{ id: string }>('SELECT tenant_id AS id FROM tenants ORDER BY tenant_id')).rows.map((r) =>
      Number(r.id),
    ),
  );

let acme: number;
let globex: number;
let initech: number;
let settingsAcme: { userId: number; ucm: number };
let securityAcme: { userId: number; ucm: number };
let globalSecurity: { userId: number; ucm: number };
let twoTenantAdmin: { userId: number; ucm: number };
let globexOnly: { userId: number; ucm: number };

beforeAll(async () => {
  db = await startTestDb();
  appRls = new pg.Pool({ connectionString: db.appRlsConnectionString, max: 4 });
  ({ acme, globex, initech } = db.ids.tenants);
  const { user, settings, security } = db.ids.roles;
  settingsAcme = await makeUser('SettingsAcme', [[settings, acme]]);
  securityAcme = await makeUser('SecurityAcme', [[security, acme]]);
  globalSecurity = await makeUser('GlobalSecurity', [[security, null]]);
  twoTenantAdmin = await makeUser('TwoTenantAdmin', [
    [user, acme],
    [security, acme],
    [user, globex],
    [settings, globex],
  ]);
  globexOnly = await makeUser('GlobexOnly', [[user, globex]]);
});

afterAll(async () => {
  await appRls.end();
  await db.shutdown();
});

describe('a view is pinned to the tenant it started in', () => {
  it('reads as the viewed user, and says who is viewing and where', async () => {
    const token = await tokenFor(settingsAcme.ucm);
    await startView(token, twoTenantAdmin.userId, acme);

    const ctx = await withSession(appRls, { token }, async (_c, ctx) => ctx);
    expect(ctx).toMatchObject({ userId: twoTenantAdmin.userId, viewerId: settingsAcme.userId, viewTenantId: acme });
    expect(await one(token, 'SELECT current_user_id()')).toBe(String(twoTenantAdmin.userId));
  });

  it('reaches no tenant but the pinned one, though the viewed user reaches more', async () => {
    const token = await tokenFor(settingsAcme.ucm);
    await startView(token, twoTenantAdmin.userId, acme);

    expect(await visibleTenants(token)).toEqual([acme]);
    expect(await one(token, 'SELECT auth_all_tenants()')).toBe(false);
    expect(
      await asSession(token, async (c) =>
        (await c.query('SELECT auth_tenant_ids() AS id')).rows.map((r) => Number(r.id)),
      ),
    ).toEqual([acme]);
    expect(await one(token, 'SELECT auth_in_tenant($1)', [globex])).toBe(false);
    expect(await one(token, 'SELECT auth_has_role($1, $2)', ['user', globex])).toBe(false);
    expect(await one(token, 'SELECT auth_has_role($1, $2)', ['settings', globex])).toBe(false);
    expect(await one(token, 'SELECT auth_has_role($1, $2)', ['user', acme])).toBe(true);
  });

  it('shows the viewed user only their own role rows in the pinned tenant, less admin roles the viewer lacks', async () => {
    const token = await tokenFor(settingsAcme.ucm);
    await startView(token, twoTenantAdmin.userId, acme);

    const rows = await asSession(
      token,
      async (c) =>
        (
          await c.query<{ name: string; tenant_id: string | null }>(
            `SELECT r.name, ur.tenant_id FROM user_roles ur JOIN roles r ON r.role_id = ur.role_id
          WHERE ur.user_id = current_user_id() ORDER BY r.name`,
          )
        ).rows,
    );
    expect(rows.map((r) => [r.name, Number(r.tenant_id)])).toEqual([['user', acme]]);
  });

  it('a global viewed user is pinned too: no global role, no other tenant', async () => {
    const token = await tokenFor(globalSecurity.ucm);
    await startView(token, db.ids.users.globalAdmin, acme);

    expect(await visibleTenants(token)).toEqual([acme]);
    expect(await one(token, 'SELECT auth_all_tenants()')).toBe(false);
    expect(await one(token, 'SELECT auth_has_role($1, NULL::bigint)', ['settings'])).toBe(false);
  });
});

describe('a view grants no admin role the viewer lacks', () => {
  it('a settings-only admin does not gain the viewed user’s security role', async () => {
    const token = await tokenFor(settingsAcme.ucm);
    await startView(token, twoTenantAdmin.userId, acme);

    expect(await one(token, 'SELECT auth_has_role($1, $2)', ['security', acme])).toBe(false);
    const ctx = await withSession(appRls, { token }, async (_c, ctx) => ctx);
    expect(ctx.roles).toEqual(['user']);
  });

  it('a security admin viewing another security admin keeps security', async () => {
    const token = await tokenFor(securityAcme.ucm);
    await startView(token, twoTenantAdmin.userId, acme);

    expect(await one(token, 'SELECT auth_has_role($1, $2)', ['security', acme])).toBe(true);
  });

  it('settings reached through the viewer’s other grants does not leak into the pinned tenant', async () => {
    const token = await tokenFor(globalSecurity.ucm);
    await startView(token, twoTenantAdmin.userId, acme);

    expect(await one(token, 'SELECT auth_has_role($1, $2)', ['settings', acme])).toBe(false);
    expect(await one(token, 'SELECT auth_has_role($1, $2)', ['security', acme])).toBe(true);
  });
});

describe('starting a view', () => {
  it('refuses a viewer who is not global viewing a global user', async () => {
    const token = await tokenFor(settingsAcme.ucm);
    await expect(startView(token, db.ids.users.globalAdmin, acme)).rejects.toMatchObject({ code: '42501' });
  });

  it('refuses a tenant the viewer cannot reach', async () => {
    const token = await tokenFor(settingsAcme.ucm);
    await expect(startView(token, twoTenantAdmin.userId, globex)).rejects.toMatchObject({ code: '42501' });
  });

  it('refuses a user who holds no role in the tenant', async () => {
    const token = await tokenFor(settingsAcme.ucm);
    await expect(startView(token, globexOnly.userId, acme)).rejects.toMatchObject({ code: '42501' });
  });

  it('refuses viewing as yourself', async () => {
    const token = await tokenFor(settingsAcme.ucm);
    await expect(startView(token, settingsAcme.userId, acme)).rejects.toMatchObject({ code: '42501' });
  });

  it('refuses starting a view from inside a view', async () => {
    const token = await tokenFor(globalSecurity.ucm);
    await startView(token, twoTenantAdmin.userId, acme);
    await expect(startView(token, securityAcme.userId, acme)).rejects.toMatchObject({ code: '42501' });
  });

  it('a global viewer may view a user in any tenant', async () => {
    const token = await tokenFor(globalSecurity.ucm);
    await startView(token, globexOnly.userId, globex);
    expect(await visibleTenants(token)).toEqual([globex]);
  });
});

describe('validateSession says whether a session is viewing', () => {
  it('names the viewed user during a view, and nobody once it ends', async () => {
    const token = await tokenFor(settingsAcme.ucm);
    expect(await validateSession(db.pool, token)).toMatchObject({ userId: settingsAcme.userId, viewUserId: null });

    await startView(token, twoTenantAdmin.userId, acme);
    expect(await validateSession(db.pool, token)).toMatchObject({
      userId: settingsAcme.userId,
      viewUserId: twoTenantAdmin.userId,
    });

    await endView(token);
    expect(await validateSession(db.pool, token)).toMatchObject({ viewUserId: null });
  });
});

describe('ending a view', () => {
  it('returns the same session to the viewer, with their own reach', async () => {
    const token = await tokenFor(globalSecurity.ucm);
    await startView(token, twoTenantAdmin.userId, acme);
    await endView(token);

    const ctx = await withSession(appRls, { token }, async (_c, ctx) => ctx);
    expect(ctx).toMatchObject({ userId: globalSecurity.userId, viewerId: null, viewTenantId: null });
    expect(await visibleTenants(token)).toEqual([acme, globex, initech]);
  });

  it('a view lapses when the viewer loses the pinned tenant', async () => {
    const viewer = await makeUser('LosesAcme', [[db.ids.roles.settings, acme]]);
    const token = await tokenFor(viewer.ucm);
    await startView(token, twoTenantAdmin.userId, acme);

    const c = await db.pool.connect();
    try {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.actor_id', $1, true)`, [String(db.ids.appInit)]);
      await c.query(`UPDATE user_roles SET deleted_at = now() WHERE user_id = $1`, [viewer.userId]);
      await c.query('COMMIT');
    } finally {
      c.release();
    }

    const ctx = await withSession(appRls, { token }, async (_c, ctx) => ctx);
    expect(ctx).toMatchObject({ userId: viewer.userId, viewerId: null, viewTenantId: null });
  });
});
