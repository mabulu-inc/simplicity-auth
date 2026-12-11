import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { InvalidInputError, RoleNotHeldError, UserNotFoundError, withUser } from '../src/index.js';
import { flatTenantScope } from '../src/scope/flat-tenant.js';
import { startTestDb, type TestDb } from './helpers/test-db.js';

describe('withUser', () => {
  let db: TestDb;
  let appRls: pg.Pool;

  beforeAll(async () => {
    db = await startTestDb();
    appRls = new pg.Pool({ connectionString: db.appRlsConnectionString, max: 2 });
  });

  afterAll(async () => {
    await appRls.end();
    await db.shutdown();
  });

  async function asAppInit<R extends pg.QueryResultRow>(sql: string, params: unknown[]): Promise<R[]> {
    const c = await db.pool.connect();
    try {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.actor_id', $1, true)`, [String(db.ids.appInit)]);
      const { rows } = await c.query<R>(sql, params);
      await c.query('COMMIT');
      return rows;
    } catch (e) {
      await c.query('ROLLBACK');
      throw e;
    } finally {
      c.release();
    }
  }

  async function makeUser(name: string, tenantId: number): Promise<number> {
    const [user] = await asAppInit<{ user_id: string }>(
      `INSERT INTO users (name, kind) VALUES ($1, 'human') RETURNING user_id`,
      [name],
    );
    const userId = Number(user!.user_id);
    await asAppInit(`INSERT INTO user_roles (user_id, role_id, tenant_id) VALUES ($1, $2, $3)`, [
      userId,
      db.ids.roles.user,
      tenantId,
    ]);
    return userId;
  }

  const tenantsSeen = (userId: number) =>
    withUser(appRls, { userId }, async (client) => {
      const { rows } = await client.query<{ tenant_id: string }>(
        `SELECT tenant_id FROM tenants
          WHERE (SELECT auth_all_tenants()) OR tenant_id = ANY (ARRAY(SELECT auth_tenant_ids()))
          ORDER BY tenant_id`,
      );
      return rows.map((r) => Number(r.tenant_id));
    });

  it('acts as the user: their identity, roles and privileges, with no session', async () => {
    const ctx = await withUser(db.pool, { userId: db.ids.users.bob }, async (client, ctx) => {
      const { rows } = await client.query<{ actor: string; sess: string; role: string; privs: string; cui: number }>(
        `SELECT current_setting('app.actor_id', true)    AS actor,
                current_setting('app.session_id', true)  AS sess,
                current_setting('app.active_role', true) AS role,
                current_setting('app.privileges', true)  AS privs,
                current_user_id()::int                   AS cui`,
      );
      expect(rows[0]).toEqual({
        actor: String(db.ids.users.bob),
        sess: `user:${db.ids.users.bob}`,
        role: 'user',
        privs: 'can_export',
        cui: db.ids.users.bob,
      });
      return ctx;
    });
    expect(ctx).toEqual({
      userId: db.ids.users.bob,
      activeRole: 'user',
      roles: ['user'],
      privileges: ['can_export'],
      viewerId: null,
      viewTenantId: null,
    });
  });

  it('sees exactly the rows a session for the same user would see, under RLS', async () => {
    expect(await tenantsSeen(db.ids.users.alice)).toEqual([db.ids.tenants.acme]);
    expect(await tenantsSeen(db.ids.users.bob)).toEqual(
      [db.ids.tenants.acme, db.ids.tenants.globex].sort((a, b) => a - b),
    );
  });

  it('reads the roles held when it runs: a removed role takes its access with it', async () => {
    const userId = await makeUser('Revoked', db.ids.tenants.globex);
    expect(await tenantsSeen(userId)).toEqual([db.ids.tenants.globex]);

    await asAppInit(`UPDATE user_roles SET deleted_at = now() WHERE user_id = $1`, [userId]);

    expect(await tenantsSeen(userId)).toEqual([]);
    const ctx = await withUser(appRls, { userId }, async (_c, ctx) => ctx);
    expect(ctx.roles).toEqual([]);
    expect(ctx.activeRole).toBeNull();
  });

  it('refuses a deactivated user before running the callback', async () => {
    const userId = await makeUser('Deactivated', db.ids.tenants.acme);
    await asAppInit(`UPDATE users SET deleted_at = now() WHERE user_id = $1`, [userId]);

    let called = false;
    await expect(
      withUser(appRls, { userId }, async () => {
        called = true;
      }),
    ).rejects.toBeInstanceOf(UserNotFoundError);
    expect(called).toBe(false);
  });

  it('refuses a user who does not exist', async () => {
    await expect(withUser(appRls, { userId: 999_999_999 }, async () => 'never')).rejects.toBeInstanceOf(
      UserNotFoundError,
    );
  });

  it('refuses a service principal: background work as a service uses withServiceContext', async () => {
    await expect(
      withUser(appRls, { userId: db.ids.users.transformWorker }, async () => 'never'),
    ).rejects.toBeInstanceOf(UserNotFoundError);
  });

  it('throws RoleNotHeldError when the user lacks the requested role', async () => {
    await expect(
      withUser(appRls, { userId: db.ids.users.alice, roleName: 'settings' }, async () => 'never'),
    ).rejects.toBeInstanceOf(RoleNotHeldError);
  });

  it('rejects an id that is not a positive integer', async () => {
    await expect(withUser(appRls, { userId: 0 }, async () => 'never')).rejects.toBeInstanceOf(InvalidInputError);
  });

  it('runs the scope hook with the resolved identity', async () => {
    const scoped = await withUser(
      appRls,
      { userId: db.ids.users.alice },
      async (client) => {
        const { rows } = await client.query<{ ids: string }>(`SELECT current_setting('app.tenant_ids', true) AS ids`);
        return rows[0]!.ids;
      },
      { scope: flatTenantScope() },
    );
    expect(scoped).toBe(String(db.ids.tenants.acme));
  });

  it('does not leak the identity to the next transaction on the connection', async () => {
    const pool = new pg.Pool({ connectionString: db.appRlsConnectionString, max: 1 });
    try {
      await withUser(pool, { userId: db.ids.users.alice }, async () => {});
      const { rows } = await pool.query<{ actor: string }>(`SELECT current_setting('app.actor_id', true) AS actor`);
      expect(rows[0]!.actor).toBe('');
    } finally {
      await pool.end();
    }
  });
});
