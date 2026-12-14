import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import pg from 'pg';
import { createSession, findUserByCommunicationMethod, validateSession, withUser } from '../src/index.js';
import {
  createScimConnection,
  createScimHandlers,
  issueScimToken,
  removeScimConnection,
  ScimRateLimitedError,
  ScimRefusedError,
  type ScimHandlers,
  type ScimProvider,
  type ScimRequestFailure,
} from '../src/scim/index.js';
import { seedVerifiedDomain } from './helpers/email-domains.js';
import { startTestDb, type TestDb } from './helpers/test-db.js';

// SCIM 2.0 provisioning (#39). Each "contract N" refers to the numbered
// contracts in that issue; each test here fails when its contract is broken.
// Request shapes are Entra's and Okta's, as the issue records them.

// A SCIM response body, read loosely: the assertions are the type check.
// oxlint-disable-next-line no-explicit-any
type ScimBody = any;

type Event =
  | { type: 'created'; userId: number }
  | { type: 'membership'; groupId: number; displayName: string; added: number[]; removed: number[] }
  | { type: 'removed'; groups: { groupId: number; displayName: string; members: number[] }[] }
  | { type: 'reactivated'; userId: number };

describe('SCIM provisioning', () => {
  let db: TestDb;
  let appRls: pg.Pool;
  let scim: ScimHandlers;
  let token: string;
  let connectionId: number;
  let principalId: number;
  let acmeSecurityAdmin: number;
  let microsoftAuthDomainId: number;
  let globexOnly: number;
  const events: Event[] = [];
  const failures: ScimRequestFailure[] = [];
  let refuseCreate: string | null = null;
  let rateLimited = false;
  let writesStarted = 0;

  const provider: ScimProvider = {
    async userCreated({ userId }) {
      if (refuseCreate) throw new ScimRefusedError(refuseCreate);
      events.push({ type: 'created', userId });
    },
    async membershipChanged({ db: client, tenantId, groupId, displayName, added, removed }) {
      events.push({ type: 'membership', groupId, displayName, added, removed });
      // The app's own rule: a group member gets 'user' in the tenant, written as the connection.
      for (const userId of added) {
        await client.query(
          `INSERT INTO user_roles (user_id, role_id, tenant_id)
           SELECT $1, role_id, $2 FROM roles WHERE name = 'user'`,
          [userId, tenantId],
        );
      }
    },
    async connectionRemoved({ groups }) {
      events.push({ type: 'removed', groups });
    },
    async writeStarted() {
      writesStarted += 1;
    },
    async userReactivated({ userId }) {
      events.push({ type: 'reactivated', userId });
    },
  };

  async function asAppInit<R extends pg.QueryResultRow>(sql: string, params: unknown[] = []): Promise<R[]> {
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

  async function makeUser(name: string, email: string, tenantId: number | null, role = 'user'): Promise<number> {
    const [u] = await asAppInit<{ id: string }>(
      `INSERT INTO users (name, kind) VALUES ($1, 'human') RETURNING user_id AS id`,
      [name],
    );
    const userId = Number(u!.id);
    await asAppInit(
      `INSERT INTO user_communication_methods (user_id, communication_channel_id, code)
       SELECT $1, communication_channel_id, $2 FROM communication_channels WHERE name = 'email'`,
      [userId, email],
    );
    if (tenantId !== null) {
      await asAppInit(
        `INSERT INTO user_roles (user_id, role_id, tenant_id) SELECT $1, role_id, $2 FROM roles WHERE name = $3`,
        [userId, tenantId, role],
      );
    }
    return userId;
  }

  async function call(
    method: string,
    path: string,
    body?: unknown,
    opts: { token?: string | null; headers?: Record<string, string> } = {},
  ): Promise<{ status: number; body: ScimBody; headers: Headers }> {
    const headers = new Headers({ 'content-type': 'application/scim+json', ...opts.headers });
    const bearer = opts.token === undefined ? token : opts.token;
    if (bearer) headers.set('authorization', `Bearer ${bearer}`);
    const res = await scim.handle(
      new Request(`https://app.test${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      }),
    );
    expect(res).not.toBeNull();
    const text = await res!.text();
    return { status: res!.status, body: text ? JSON.parse(text) : null, headers: res!.headers };
  }

  const filterUsers = (expr: string) => call('GET', `/scim/v2/Users?filter=${encodeURIComponent(expr)}`);

  // An Okta-style create.
  const createUser = (userName: string, extra: Record<string, unknown> = {}) =>
    call('POST', '/scim/v2/Users', {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
      userName,
      name: { givenName: 'Test', familyName: userName.split('@')[0] },
      emails: [{ primary: true, value: userName, type: 'work' }],
      displayName: `Test ${userName}`,
      active: true,
      password: 'placeholder-from-okta',
      ...extra,
    });

  const asSecurityAdmin = <T>(fn: (client: pg.PoolClient) => Promise<T>) =>
    withUser(appRls, { userId: acmeSecurityAdmin }, fn);

  beforeAll(async () => {
    db = await startTestDb();
    appRls = new pg.Pool({ connectionString: db.appRlsConnectionString, max: 4 });
    const { acme, globex } = db.ids.tenants;
    await seedVerifiedDomain(db, acme, 'acme.com');
    await seedVerifiedDomain(db, globex, 'globex.com');
    // Verified by both tenants: neither may provision it (contract 2).
    await seedVerifiedDomain(db, acme, 'shared.example');
    await seedVerifiedDomain(db, globex, 'shared.example');

    acmeSecurityAdmin = await makeUser('AcmeSecurity', 'security@admins.example', acme, 'security');
    globexOnly = await makeUser('GlobexOnly', 'only@globex.com', globex);

    const [ad] = await asAppInit<{ id: string }>(
      `SELECT auth_domain_id AS id FROM auth_domains WHERE tenant_id = $1 AND display_name = 'Microsoft'`,
      [acme],
    );
    microsoftAuthDomainId = Number(ad!.id);
    connectionId = await asSecurityAdmin((c) => createScimConnection(c, microsoftAuthDomainId));
    token = (await asSecurityAdmin((c) => issueScimToken(c, connectionId))).token;
    const [p] = await asAppInit<{ id: string }>(
      `SELECT principal_user_id AS id FROM scim_connections WHERE scim_connection_id = $1`,
      [connectionId],
    );
    principalId = Number(p!.id);

    scim = createScimHandlers({
      pool: appRls,
      basePath: '/scim/v2',
      provider,
      maxPageSize: 50,
      beforeRequest: () => {
        if (rateLimited) throw new ScimRateLimitedError(2.5);
      },
      onRequestFailure: (f) => {
        failures.push(f);
      },
    });
  });

  afterAll(async () => {
    await appRls.end();
    await db.shutdown();
  });

  beforeEach(() => {
    events.length = 0;
    failures.length = 0;
    refuseCreate = null;
    rateLimited = false;
    writesStarted = 0;
  });

  describe('protocol', () => {
    it('answers null outside basePath, so the host can fall through', async () => {
      expect(await scim.handle(new Request('https://app.test/auth/session'))).toBeNull();
    });

    it('refuses a missing or unknown token with 401 and a SCIM error body', async () => {
      for (const t of [null, 'not-a-token']) {
        const res = await call('GET', '/scim/v2/Users', undefined, { token: t });
        expect(res.status).toBe(401);
        expect(res.headers.get('www-authenticate')).toBe('Bearer');
        expect(res.body).toMatchObject({
          schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
          status: '401',
        });
      }
    });

    it('describes exactly what is implemented', async () => {
      const spc = await call('GET', '/scim/v2/ServiceProviderConfig');
      expect(spc.status).toBe(200);
      expect(spc.headers.get('content-type')).toBe('application/scim+json');
      expect(spc.body).toMatchObject({
        patch: { supported: true },
        bulk: { supported: false },
        sort: { supported: false },
        etag: { supported: false },
        changePassword: { supported: false },
        filter: { supported: true, maxResults: 50 },
      });
      const types = await call('GET', '/scim/v2/ResourceTypes');
      expect(types.body.Resources.map((r: { id: string }) => r.id)).toEqual(['User', 'Group']);
      const user = await call('GET', '/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:User');
      const names = user.body.attributes.map((a: { name: string }) => a.name);
      expect(names).toEqual(['userName', 'name', 'displayName', 'emails', 'active', 'groups']);
      expect(names).not.toContain('phoneNumbers');
    });

    it("answers Entra's Test Connection (a random userName) with an empty list, not an error", async () => {
      const res = await filterUsers(`userName eq "${crypto.randomUUID()}"`);
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({ totalResults: 0, Resources: [] });
    });

    it('ignores the query string when routing (Entra appends aadOptscim062020)', async () => {
      const res = await call('GET', '/scim/v2/Users?aadOptscim062020');
      expect(res.status).toBe(200);
    });

    it('looks people up by their work email, as Entra does when an admin matches on it', async () => {
      const lookedUp = await makeUser('Looked Up', 'looked-up@acme.com', db.ids.tenants.acme);
      for (const expr of [
        'emails[type eq "work"].value eq "LOOKED-UP@acme.com"',
        'emails.value eq "looked-up@acme.com"',
        'urn:ietf:params:scim:schemas:core:2.0:User:emails[type eq "work"].value eq "looked-up@acme.com"',
      ]) {
        const res = await filterUsers(expr);
        expect(res.status, expr).toBe(200);
        expect(
          res.body.Resources.map((r: { id: string }) => Number(r.id)),
          expr,
        ).toEqual([lookedUp]);
      }
      expect((await filterUsers('emails.value eq "nobody@acme.com"')).body.totalResults).toBe(0);
    });

    it('lets the app take its own locks first in every write, and not in a read', async () => {
      await call('GET', '/scim/v2/Users');
      expect(writesStarted).toBe(0);
      const created = await createUser('locks-first@acme.com');
      expect(writesStarted).toBe(1);
      await call('PATCH', `/scim/v2/Users/${created.body.id}`, {
        Operations: [{ op: 'replace', path: 'displayName', value: 'Locks First' }],
      });
      expect(writesStarted).toBe(2);
    });

    it('refuses a filter it does not implement with 400 invalidFilter', async () => {
      for (const expr of ['userName sw "a"', 'displayName eq "x"', 'userName eq "a" or userName eq "b"']) {
        const res = await filterUsers(expr);
        expect(res.status, expr).toBe(400);
        expect(res.body.scimType).toBe('invalidFilter');
      }
    });

    it('turns a request away with 429 and whole-second Retry-After from beforeRequest', async () => {
      rateLimited = true;
      const res = await call('GET', '/scim/v2/Users');
      expect(res.status).toBe(429);
      expect(res.headers.get('retry-after')).toBe('3');
    });

    it('bounds the request body', async () => {
      const res = await call('POST', '/scim/v2/Users', {
        userName: 'big@acme.com',
        displayName: 'x'.repeat(1024 * 1024),
      });
      expect(res.status).toBe(413);
    });

    it('records when the token was last used', async () => {
      const [row] = await asAppInit<{ last: Date | null }>(
        `SELECT max(last_used_at) AS last FROM scim_tokens WHERE scim_connection_id = $1`,
        [connectionId],
      );
      expect(row!.last).toBeInstanceOf(Date);
    });
  });

  describe('users', () => {
    it('creates a person with no access, who can then sign in with the address', async () => {
      expect((await filterUsers('userName eq "grace@acme.com"')).body.totalResults).toBe(0);
      const res = await createUser('grace@acme.com', { externalId: 'okta-grace' });
      expect(res.status).toBe(201);
      expect(res.headers.get('location')).toBe(`https://app.test/scim/v2/Users/${res.body.id}`);
      expect(res.body).toMatchObject({
        userName: 'grace@acme.com',
        externalId: 'okta-grace',
        active: true,
        displayName: 'Test grace@acme.com',
        name: { givenName: 'Test', familyName: 'grace' },
        groups: [],
      });
      expect(res.body.password).toBeUndefined();
      const userId = Number(res.body.id);
      expect(events).toEqual([{ type: 'created', userId }]);

      const roles = await asAppInit(`SELECT 1 FROM user_roles WHERE user_id = $1`, [userId]);
      expect(roles).toHaveLength(0);
      const found = await findUserByCommunicationMethod(db.pool, { channel: 'email', code: 'GRACE@acme.com' });
      expect(found?.userId).toBe(userId);

      // Readable by id, and by externalId.
      expect((await call('GET', `/scim/v2/Users/${userId}`)).body.userName).toBe('grace@acme.com');
      expect((await filterUsers('externalId eq "okta-grace"')).body.Resources[0].id).toBe(String(userId));
    });

    it('attributes every write to the connection, never to a shared actor (contract 11)', async () => {
      const res = await createUser('attributed@acme.com');
      const [row] = await asAppInit<{ createdBy: string; updatedBy: string; principalName: string }>(
        `SELECT u.created_by AS "createdBy", u.updated_by AS "updatedBy", p.name AS "principalName"
         FROM users u JOIN users p ON p.user_id = u.created_by WHERE u.user_id = $1`,
        [Number(res.body.id)],
      );
      expect(Number(row!.createdBy)).toBe(principalId);
      expect(Number(row!.updatedBy)).toBe(principalId);
      expect(row!.principalName).toBe(`scim-connection-${connectionId}`);
    });

    it("keeps both Entra's userName (UPN) and its work email as sign-in addresses (contract 12)", async () => {
      const res = await call('POST', '/scim/v2/Users', {
        schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
        externalId: 'ada',
        userName: 'ada.upn@acme.com',
        active: true,
        displayName: 'Ada Lovelace',
        emails: [{ primary: true, type: 'work', value: 'ada@acme.com' }],
        // Entra's default mapping also sends these; they are accepted and ignored.
        title: 'Countess',
        phoneNumbers: [{ type: 'mobile', value: '+15555550100' }],
        'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User': { department: 'Math' },
      });
      expect(res.status).toBe(201);
      const userId = Number(res.body.id);
      for (const code of ['ada.upn@acme.com', 'ada@acme.com']) {
        expect((await findUserByCommunicationMethod(db.pool, { channel: 'email', code }))?.userId).toBe(userId);
      }
      // Phone numbers never become a sign-in channel (contract 3).
      const phones = await asAppInit(
        `SELECT 1 FROM user_communication_methods m JOIN communication_channels cc USING (communication_channel_id)
         WHERE m.user_id = $1 AND cc.name = 'phone'`,
        [userId],
      );
      expect(phones).toHaveLength(0);
      expect(res.body.title).toBeUndefined();
    });

    it('refuses a userName outside the governed domains, with a detail that says how to fix it (contract 2)', async () => {
      for (const userName of ['eve@gmail.com', 'eve@acme.onmicrosoft.com', 'eve@shared.example', 'eve@globex.com']) {
        const res = await createUser(userName);
        expect(res.status, userName).toBe(400);
        expect(res.body.scimType).toBe('invalidValue');
        expect(res.body.detail).toContain('map userName from the mail attribute');
      }
      // And a lookup of such an address matches nobody, even one that exists.
      expect((await filterUsers('userName eq "bob@globex.com"')).body.totalResults).toBe(0);
      expect(failures.map((f) => f.status)).toEqual([400, 400, 400, 400]);
      expect(failures[0]).toMatchObject({ connectionId, tenantId: db.ids.tenants.acme, scimType: 'invalidValue' });
    });

    it('keeps an email at another domain as an attribute, never as a sign-in address (contract 3)', async () => {
      const res = await createUser('lin@acme.com', {
        emails: [
          { value: 'lin@acme.com', type: 'work', primary: true },
          { value: 'lin@gmail.com', type: 'home' },
        ],
      });
      expect(res.status).toBe(201);
      expect(res.body.emails).toHaveLength(2);
      expect(await findUserByCommunicationMethod(db.pool, { channel: 'email', code: 'lin@gmail.com' })).toBeNull();
    });

    it('sees only its own tenant, whatever the request says (contracts 1 and 5)', async () => {
      const res = await call('GET', `/scim/v2/Users/${globexOnly}`, undefined, {
        headers: { 'x-tenant': 'globex', host: 'globex.app.test' },
      });
      expect(res.status).toBe(404);
      // Bob holds a role in acme but his address is at globex.com: invisible too.
      expect((await call('GET', `/scim/v2/Users/${db.ids.users.bob}`)).status).toBe(404);

      // The database holds the line even for code that forgets to filter.
      const client = await appRls.connect();
      try {
        await client.query('BEGIN');
        await client.query(`SELECT set_config('app.actor_id', $1, true)`, [String(principalId)]);
        const read = await client.query(`SELECT 1 FROM users WHERE user_id = $1`, [globexOnly]);
        expect(read.rows).toHaveLength(0);
        const write = await client.query(`UPDATE users SET name = 'hacked' WHERE user_id = $1`, [globexOnly]);
        expect(write.rowCount).toBe(0);
        await expect(client.query(`SELECT auth_scim_end_sessions($1)`, [globexOnly])).rejects.toThrow(/not managed/);
      } finally {
        await client.query('ROLLBACK');
        client.release();
      }
    });

    it('never shows service users', async () => {
      const res = await call('GET', `/scim/v2/Users/${principalId}`);
      expect(res.status).toBe(404);
      const all = await call('GET', '/scim/v2/Users?count=50');
      expect(all.body.Resources.map((r: { id: string }) => Number(r.id))).not.toContain(principalId);
    });

    it('answers an address held by someone it cannot see with 409, without saying who (contract 4)', async () => {
      // NoRoles has noroles@acme.com but no role in acme, so the connection cannot see them.
      expect((await call('GET', `/scim/v2/Users/${db.ids.users.noRoles}`)).status).toBe(404);
      const res = await createUser('noroles@acme.com');
      expect(res.status).toBe(409);
      expect(res.body.scimType).toBe('uniqueness');
      expect(res.body.detail).toContain('cannot see');
      expect(res.body.detail).not.toContain('NoRoles');
      expect(res.body.detail).not.toContain(String(db.ids.users.noRoles));
    });

    it('adopts an existing person on its first write, not on lookup (contract 6)', async () => {
      const alice = db.ids.users.alice;
      const found = await filterUsers('userName eq "ALICE@acme.com"');
      expect(found.body.totalResults).toBe(1);
      expect(found.body.Resources[0]).toMatchObject({ id: String(alice), userName: 'alice@acme.com', active: true });
      const linked = () =>
        asAppInit(`SELECT 1 FROM scim_user_links WHERE user_id = $1 AND deleted_at IS NULL`, [alice]);
      expect(await linked()).toHaveLength(0);

      // Entra's form without aadOptscim062020: capitalized op.
      const res = await call('PATCH', `/scim/v2/Users/${alice}`, {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'Replace', path: 'displayName', value: 'Alice Liddell' }],
      });
      expect(res.status).toBe(200);
      expect(res.body.displayName).toBe('Alice Liddell');
      expect(await linked()).toHaveLength(1);
      // Adoption is not creation: the provider is not asked for access.
      expect(events).toEqual([]);
    });

    it('adopts, on create, the one person its addresses already belong to (contract 6)', async () => {
      const existing = await makeUser('Pat Before', 'pat@acme.com', db.ids.tenants.acme);
      events.length = 0;
      const res = await createUser('p.before@acme.com', {
        emails: [{ value: 'pat@acme.com', type: 'work', primary: true }],
      });
      expect(res.status).toBe(201);
      expect(Number(res.body.id)).toBe(existing);
      expect(events).toEqual([]);
      expect(
        (await findUserByCommunicationMethod(db.pool, { channel: 'email', code: 'p.before@acme.com' }))?.userId,
      ).toBe(existing);
    });

    it('refuses, on create, addresses that belong to two different people (contract 6)', async () => {
      const one = await makeUser('Twin One', 'twin1@acme.com', db.ids.tenants.acme);
      const two = await makeUser('Twin Two', 'twin2@acme.com', db.ids.tenants.acme);
      const res = await createUser('twin1@acme.com', { emails: [{ value: 'twin2@acme.com', type: 'work' }] });
      expect(res.status).toBe(409);
      expect(res.body.scimType).toBe('uniqueness');
      expect(res.body.detail).toContain(String(one));
      expect(res.body.detail).toContain(String(two));
    });

    it('gives the IdP sole ownership of a managed name, address and active state (contract 7)', async () => {
      const res = await createUser('owned@acme.com');
      const userId = Number(res.body.id);
      await asAppInit(
        `INSERT INTO user_roles (user_id, role_id, tenant_id) SELECT $1, role_id, $2 FROM roles WHERE name = 'user'`,
        [userId, db.ids.tenants.acme],
      );
      await asSecurityAdmin(async (client) => {
        await client.query('SAVEPOINT s');
        await expect(client.query(`UPDATE users SET name = 'Renamed' WHERE user_id = $1`, [userId])).rejects.toThrow(
          /managed by SCIM connection/,
        );
        await client.query('ROLLBACK TO SAVEPOINT s');
        await expect(client.query(`UPDATE users SET deleted_at = now() WHERE user_id = $1`, [userId])).rejects.toThrow(
          /managed by SCIM connection/,
        );
        await client.query('ROLLBACK TO SAVEPOINT s');
        await expect(
          client.query(
            `UPDATE user_communication_methods SET deleted_at = now() WHERE user_id = $1 AND code = 'owned@acme.com'`,
            [userId],
          ),
        ).rejects.toThrow(/managed by SCIM connection/);
        await client.query('ROLLBACK TO SAVEPOINT s');
        await expect(
          client.query(
            `INSERT INTO user_communication_methods (user_id, communication_channel_id, code)
             SELECT $1, communication_channel_id, 'second@acme.com' FROM communication_channels WHERE name = 'email'`,
            [userId],
          ),
        ).rejects.toThrow(/managed by SCIM connection/);
        await client.query('ROLLBACK TO SAVEPOINT s');
        // An address at an ungoverned domain, and access, stay the admin's to edit.
        await client.query(
          `INSERT INTO user_communication_methods (user_id, communication_channel_id, code)
           SELECT $1, communication_channel_id, 'owned@personal.example' FROM communication_channels WHERE name = 'email'`,
          [userId],
        );
        const revoked = await client.query(`UPDATE user_roles SET deleted_at = now() WHERE user_id = $1`, [userId]);
        expect(revoked.rowCount).toBe(1);
      });
      // A managed person left with no role is still visible to the IdP (contract 4).
      expect((await call('GET', `/scim/v2/Users/${userId}`)).status).toBe(200);
    });

    const grant = (userId: number, tenantId: number, role = 'user') =>
      asAppInit(
        `INSERT INTO user_roles (user_id, role_id, tenant_id) SELECT $1, role_id, $2 FROM roles WHERE name = $3`,
        [userId, tenantId, role],
      );
    const liveRoles = async (userId: number) =>
      (
        await asAppInit<{ tenant_id: string; name: string }>(
          `SELECT ur.tenant_id, r.name FROM user_roles ur JOIN roles r ON r.role_id = ur.role_id
           WHERE ur.user_id = $1 AND ur.deleted_at IS NULL ORDER BY ur.tenant_id, r.name`,
          [userId],
        )
      ).map((r) => `${Number(r.tenant_id)}:${r.name}`);
    const accountOff = async (userId: number) =>
      (
        await asAppInit<{ off: boolean }>(`SELECT deleted_at IS NOT NULL AS off FROM users WHERE user_id = $1`, [
          userId,
        ])
      )[0]!.off;
    const setActive = (userId: number, value: unknown) =>
      call('PATCH', `/scim/v2/Users/${userId}`, { Operations: [{ op: 'Replace', path: 'active', value }] });

    it('turns a person off in its own tenant only, ends every session, and turns them back on with exactly that access (contract 8)', async () => {
      const { acme, globex } = db.ids.tenants;
      const userId = Number((await createUser('leaver@acme.com')).body.id);
      await grant(userId, acme, 'user');
      await grant(userId, acme, 'settings');
      await grant(userId, globex, 'user');
      const found = await findUserByCommunicationMethod(db.pool, { channel: 'email', code: 'leaver@acme.com' });
      const session = await createSession(db.pool, {
        userCommunicationMethodId: found!.userCommunicationMethodId,
        ttl: '1 hour',
      });
      await validateSession(db.pool, session.token);

      // Entra without its flag: active as the string "False".
      const off = await setActive(userId, 'False');
      expect(off.status).toBe(200);
      expect(off.body.active).toBe(false);
      expect(await liveRoles(userId)).toEqual([`${globex}:user`]);
      expect(await accountOff(userId)).toBe(false);
      await expect(validateSession(db.pool, session.token)).rejects.toThrow();
      // Still visible, as inactive, so the IdP can turn them back on (contract 4).
      expect((await filterUsers('userName eq "leaver@acme.com"')).body.Resources[0].active).toBe(false);

      // Entra with its flag: lowercase op, real boolean, path-less.
      events.length = 0;
      const on = await call('PATCH', `/scim/v2/Users/${userId}`, {
        Operations: [{ op: 'replace', value: { active: true } }],
      });
      expect(on.body.active).toBe(true);
      expect(await liveRoles(userId)).toEqual([`${acme}:settings`, `${acme}:user`, `${globex}:user`].sort());
      expect(events).toEqual([{ type: 'reactivated', userId }]);
    });

    it('deactivates the account when no access is left anywhere, and turning them back on restores it (contract 8)', async () => {
      const userId = Number((await createUser('only-here@acme.com')).body.id);
      await grant(userId, db.ids.tenants.acme);
      await setActive(userId, false);
      expect(await accountOff(userId)).toBe(true);
      expect(await findUserByCommunicationMethod(db.pool, { channel: 'email', code: 'only-here@acme.com' })).toBeNull();
      await setActive(userId, true);
      expect(await accountOff(userId)).toBe(false);
      expect(await liveRoles(userId)).toEqual([`${db.ids.tenants.acme}:user`]);
    });

    it('lets nothing give a person access in a tenant that turned them off (contract 8)', async () => {
      const userId = Number((await createUser('kept-out@acme.com')).body.id);
      await grant(userId, db.ids.tenants.acme);
      await setActive(userId, false);
      await expect(grant(userId, db.ids.tenants.acme)).rejects.toThrow(/turned off/);
      await grant(userId, db.ids.tenants.globex);
      expect(await liveRoles(userId)).toEqual([`${db.ids.tenants.globex}:user`]);
    });

    it('does not tell the app about group changes for a person turned off, and tells it when they are back (contract 8)', async () => {
      const userId = Number((await createUser('off-member@acme.com')).body.id);
      await setActive(userId, false);
      events.length = 0;
      const group = await call('POST', '/scim/v2/Groups', {
        displayName: 'While Off',
        members: [{ value: String(userId) }],
      });
      expect(group.status).toBe(201);
      expect(events).toEqual([]);
      await setActive(userId, true);
      expect(events).toEqual([{ type: 'reactivated', userId }]);
    });

    it('withdraws a role being given at the moment the person is turned off, instead of missing it (contract 8)', async () => {
      const userId = Number((await createUser('mid-grant@acme.com')).body.id);
      await grant(userId, db.ids.tenants.acme);
      const giving = await db.pool.connect();
      let turningOff: Promise<unknown> | undefined;
      try {
        await giving.query('BEGIN');
        await giving.query(`SELECT set_config('app.actor_id', $1, true)`, [String(db.ids.appInit)]);
        await giving.query(
          `INSERT INTO user_roles (user_id, role_id, tenant_id) SELECT $1, role_id, $2 FROM roles WHERE name = 'settings'`,
          [userId, db.ids.tenants.acme],
        );
        turningOff = setActive(userId, false);
        let waited = false;
        for (let i = 0; i < 40 && !waited; i++) {
          const [row] = await asAppInit<{ n: number }>(
            `SELECT count(*)::int AS n FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'`,
          );
          waited = row!.n > 0;
          if (!waited) await new Promise((resolve) => setTimeout(resolve, 50));
        }
        expect(waited).toBe(true);
        await giving.query('COMMIT');
      } finally {
        giving.release();
      }
      await turningOff;
      expect(await liveRoles(userId)).toEqual([]);
    });

    it("keeps a connection's own principal from rewriting what it withdrew (contract 5)", async () => {
      const userId = Number((await createUser('tamper@acme.com')).body.id);
      const c = await appRls.connect();
      try {
        await c.query('BEGIN');
        await c.query(`SELECT set_config('app.actor_id', $1, true)`, [String(principalId)]);
        await expect(
          c.query(
            `UPDATE scim_user_links SET withdrawn_user_role_ids = '{1}', deactivated_at = now() WHERE user_id = $1`,
            [userId],
          ),
        ).rejects.toThrow(/permission denied/);
      } finally {
        await c.query('ROLLBACK');
        c.release();
      }
    });

    it('creates a person turned off with whatever access the app gives at creation withdrawn', async () => {
      const res = await createUser('born-off@acme.com', { active: false });
      expect(res.status).toBe(201);
      expect(res.body.active).toBe(false);
      expect(await liveRoles(Number(res.body.id))).toEqual([]);
    });

    it("updates by Okta's GET-then-PUT, and a PUT without active leaves it alone (contract 10)", async () => {
      const created = await createUser('okta@acme.com');
      const id = created.body.id;
      const { body: current } = await call('GET', `/scim/v2/Users/${id}`);
      const put = await call('PUT', `/scim/v2/Users/${id}`, {
        ...current,
        name: { givenName: 'Okta', familyName: 'Renamed' },
      });
      expect(put.status).toBe(200);
      expect(put.body.name).toEqual({ givenName: 'Okta', familyName: 'Renamed' });

      await call('PUT', `/scim/v2/Users/${id}`, { ...current, active: false });
      const { active: _active, ...withoutActive } = current;
      const left = await call('PUT', `/scim/v2/Users/${id}`, withoutActive);
      expect(left.body.active).toBe(false);
      const back = await call('PUT', `/scim/v2/Users/${id}`, { ...current, active: true });
      expect(back.body.active).toBe(true);
    });

    it('moves a sign-in address with the IdP, retiring only what it sent before', async () => {
      const created = await createUser('mover@acme.com');
      const id = Number(created.body.id);
      // An address at a governed domain set by hand before adoption would survive; this one the IdP sent.
      const res = await call('PATCH', `/scim/v2/Users/${id}`, {
        Operations: [
          { op: 'replace', path: 'userName', value: 'moved@acme.com' },
          { op: 'replace', path: 'emails[type eq "work"].value', value: 'moved@acme.com' },
        ],
      });
      expect(res.status).toBe(200);
      expect(res.body.userName).toBe('moved@acme.com');
      expect((await findUserByCommunicationMethod(db.pool, { channel: 'email', code: 'moved@acme.com' }))?.userId).toBe(
        id,
      );
      expect(await findUserByCommunicationMethod(db.pool, { channel: 'email', code: 'mover@acme.com' })).toBeNull();
    });

    it('refuses an address another visible person holds, naming them', async () => {
      const a = await createUser('first@acme.com');
      const b = await createUser('second@acme.com');
      const res = await call('PATCH', `/scim/v2/Users/${b.body.id}`, {
        Operations: [{ op: 'replace', path: 'userName', value: 'first@acme.com' }],
      });
      expect(res.status).toBe(409);
      expect(res.body.detail).toContain(`id ${a.body.id}`);
    });

    it('DELETE retires the identity, and the address can be provisioned again as a new person (contract 9)', async () => {
      const first = await createUser('reused@acme.com');
      const id = Number(first.body.id);
      const del = await call('DELETE', `/scim/v2/Users/${id}`);
      expect(del.status).toBe(204);
      expect((await call('GET', `/scim/v2/Users/${id}`)).status).toBe(404);
      const [row] = await asAppInit<{ gone: boolean; linked: boolean }>(
        `SELECT u.deleted_at IS NOT NULL AS gone,
                EXISTS (SELECT 1 FROM scim_user_links l WHERE l.user_id = u.user_id AND l.deleted_at IS NULL) AS linked
         FROM users u WHERE u.user_id = $1`,
        [id],
      );
      expect(row).toEqual({ gone: true, linked: false });

      const again = await createUser('reused@acme.com');
      expect(again.status).toBe(201);
      expect(Number(again.body.id)).not.toBe(id);
    });

    it('DELETE takes away access in its own tenant only, and keeps the account of someone with access elsewhere (contract 9)', async () => {
      const id = Number((await createUser('moves-on@acme.com')).body.id);
      await grant(id, db.ids.tenants.acme);
      await grant(id, db.ids.tenants.globex);
      expect((await call('DELETE', `/scim/v2/Users/${id}`)).status).toBe(204);
      expect(await liveRoles(id)).toEqual([`${db.ids.tenants.globex}:user`]);
      expect(await accountOff(id)).toBe(false);
      expect((await call('GET', `/scim/v2/Users/${id}`)).status).toBe(404);
    });

    it('lets the provider refuse a create, writing nothing, with its message as the detail', async () => {
      refuseCreate = 'Seats are full for this organization.';
      const res = await createUser('refused@acme.com');
      expect(res.status).toBe(400);
      expect(res.body.detail).toBe('Seats are full for this organization.');
      expect(await findUserByCommunicationMethod(db.pool, { channel: 'email', code: 'refused@acme.com' })).toBeNull();
    });

    it('pages with startIndex and count in a stable order', async () => {
      const all = await call('GET', '/scim/v2/Users?startIndex=1&count=50');
      const total = all.body.totalResults;
      expect(total).toBeGreaterThan(3);
      const page = await call('GET', '/scim/v2/Users?startIndex=2&count=2');
      expect(page.body).toMatchObject({ totalResults: total, startIndex: 2, itemsPerPage: 2 });
      expect(page.body.Resources.map((r: { id: string }) => r.id)).toEqual(
        all.body.Resources.slice(1, 3).map((r: { id: string }) => r.id),
      );
      expect((await call('GET', '/scim/v2/Users?count=500')).body.itemsPerPage).toBeLessThanOrEqual(50);
    });
  });

  describe('groups', () => {
    it('follows Entra: an empty group, then members by PATCH, read without members', async () => {
      const u1 = Number((await createUser('g1@acme.com')).body.id);
      const u2 = Number((await createUser('g2@acme.com')).body.id);
      events.length = 0;

      const created = await call('POST', '/scim/v2/Groups', {
        schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'],
        externalId: 'entra-eng',
        displayName: 'Engineering',
        members: [],
      });
      expect(created.status).toBe(201);
      const gid = Number(created.body.id);
      expect(events).toEqual([]);

      const add = await call('PATCH', `/scim/v2/Groups/${gid}`, {
        Operations: [{ op: 'Add', path: 'members', value: [{ value: String(u1) }, { value: String(u2) }] }],
      });
      expect(add.status).toBe(204);
      expect(events).toEqual([
        { type: 'membership', groupId: gid, displayName: 'Engineering', added: [u1, u2], removed: [] },
      ]);
      // The provider's grant is attributed to the connection.
      const [grant] = await asAppInit<{ by: string }>(
        `SELECT created_by AS by FROM user_roles WHERE user_id = $1 AND deleted_at IS NULL`,
        [u1],
      );
      expect(Number(grant!.by)).toBe(principalId);

      const byName = await call(
        'GET',
        `/scim/v2/Groups?excludedAttributes=members&filter=${encodeURIComponent('displayName eq "engineering"')}`,
      );
      expect(byName.body.totalResults).toBe(1);
      expect(byName.body.Resources[0].members).toBeUndefined();
      const full = await call('GET', `/scim/v2/Groups/${gid}`);
      expect(full.body.members.map((m: { value: string }) => m.value)).toEqual([String(u1), String(u2)]);
      expect((await call('GET', `/scim/v2/Users/${u1}`)).body.groups).toEqual([
        { value: String(gid), display: 'Engineering', $ref: `https://app.test/scim/v2/Groups/${gid}` },
      ]);

      events.length = 0;
      // With the flag: a filtered remove path.
      await call('PATCH', `/scim/v2/Groups/${gid}`, {
        Operations: [{ op: 'remove', path: `members[value eq "${u1}"]` }],
      });
      // Without it: remove with a value list.
      await call('PATCH', `/scim/v2/Groups/${gid}`, {
        Operations: [{ op: 'Remove', path: 'members', value: [{ value: String(u2) }] }],
      });
      expect(events).toEqual([
        { type: 'membership', groupId: gid, displayName: 'Engineering', added: [], removed: [u1] },
        { type: 'membership', groupId: gid, displayName: 'Engineering', added: [], removed: [u2] },
      ]);
    });

    it('follows Okta: rename and membership by PUT; DELETE removes every member', async () => {
      const u1 = Number((await createUser('o1@acme.com')).body.id);
      const u2 = Number((await createUser('o2@acme.com')).body.id);
      const created = await call('POST', '/scim/v2/Groups', { displayName: 'Sales', members: [{ value: String(u1) }] });
      const gid = Number(created.body.id);
      events.length = 0;

      const put = await call('PUT', `/scim/v2/Groups/${gid}`, {
        displayName: 'Sales EMEA',
        members: [{ value: String(u2) }],
      });
      expect(put.status).toBe(200);
      expect(put.body.displayName).toBe('Sales EMEA');
      expect(events).toEqual([
        { type: 'membership', groupId: gid, displayName: 'Sales EMEA', added: [u2], removed: [u1] },
      ]);

      events.length = 0;
      expect((await call('DELETE', `/scim/v2/Groups/${gid}`)).status).toBe(204);
      expect(events).toEqual([
        { type: 'membership', groupId: gid, displayName: 'Sales EMEA', added: [], removed: [u2] },
      ]);
      expect((await call('GET', `/scim/v2/Groups/${gid}`)).status).toBe(404);
    });

    it("tells the provider when a person's DELETE takes them out of a group", async () => {
      const u = Number((await createUser('member-gone@acme.com')).body.id);
      const gid = Number(
        (await call('POST', '/scim/v2/Groups', { displayName: 'Leavers', members: [{ value: String(u) }] })).body.id,
      );
      events.length = 0;
      await call('DELETE', `/scim/v2/Users/${u}`);
      expect(events).toEqual([{ type: 'membership', groupId: gid, displayName: 'Leavers', added: [], removed: [u] }]);
    });

    it('refuses a member it cannot see, and a duplicate name', async () => {
      const res = await call('POST', '/scim/v2/Groups', {
        displayName: 'Mixed',
        members: [{ value: String(globexOnly) }, { value: 'nope' }],
      });
      expect(res.status).toBe(400);
      expect(res.body.detail).toContain(String(globexOnly));
      expect((await call('POST', '/scim/v2/Groups', { displayName: 'Unique' })).status).toBe(201);
      const dup = await call('POST', '/scim/v2/Groups', { displayName: 'UNIQUE' });
      expect(dup.status).toBe(409);
      expect(dup.body.scimType).toBe('uniqueness');
    });
  });

  describe('connections and tokens', () => {
    it('lets only a security admin create a connection', async () => {
      await expect(
        withUser(appRls, { userId: db.ids.users.alice }, (c) => createScimConnection(c, microsoftAuthDomainId)),
      ).rejects.toThrow(/not authorized/);
    });

    it('holds at most two live tokens, so an admin can rotate without a gap', async () => {
      const second = await asSecurityAdmin((c) => issueScimToken(c, connectionId));
      expect((await call('GET', '/scim/v2/Users', undefined, { token: second.token })).status).toBe(200);
      await expect(asSecurityAdmin((c) => issueScimToken(c, connectionId))).rejects.toThrow(
        /already has 2 live tokens/,
      );
      await asSecurityAdmin((c) =>
        c.query(`UPDATE scim_tokens SET deleted_at = now() WHERE scim_token_id = $1`, [second.tokenId]),
      );
      expect((await call('GET', '/scim/v2/Users', undefined, { token: second.token })).status).toBe(401);
      expect((await call('GET', '/scim/v2/Users')).status).toBe(200);
    });

    it('never lets the request role read a token hash', async () => {
      await expect(asSecurityAdmin((c) => c.query(`SELECT token_hash FROM scim_tokens`))).rejects.toThrow(
        /permission denied/,
      );
    });

    it('removing a connection asks the provider, leaves its people unmanaged and active, and stops its tokens', async () => {
      // A second connection, on globex's auth domain, so the main one stays for other tests.
      const globexAdmin = await makeUser(
        'GlobexSecurity',
        'sec@admins-globex.example',
        db.ids.tenants.globex,
        'security',
      );
      const [ad] = await asAppInit<{ id: string }>(
        `SELECT auth_domain_id AS id FROM auth_domains WHERE tenant_id = $1`,
        [db.ids.tenants.globex],
      );
      const asGlobexAdmin = <T>(fn: (c: pg.PoolClient) => Promise<T>) => withUser(appRls, { userId: globexAdmin }, fn);
      const id = await asGlobexAdmin((c) => createScimConnection(c, Number(ad!.id)));
      const globexToken = (await asGlobexAdmin((c) => issueScimToken(c, id))).token;
      const created = await call(
        'POST',
        '/scim/v2/Users',
        { userName: 'kept@globex.com', displayName: 'Kept' },
        { token: globexToken },
      );
      const userId = Number(created.body.id);
      const group = await call(
        'POST',
        '/scim/v2/Groups',
        { displayName: 'Ops', members: [{ value: String(userId) }] },
        { token: globexToken },
      );
      events.length = 0;

      await asGlobexAdmin((c) => removeScimConnection(c, id, provider));
      expect(events).toEqual([
        { type: 'removed', groups: [{ groupId: Number(group.body.id), displayName: 'Ops', members: [userId] }] },
      ]);
      expect((await call('GET', '/scim/v2/Users', undefined, { token: globexToken })).status).toBe(401);
      // Unmanaged now: the admin may rename them, and nobody was deactivated.
      await asGlobexAdmin((c) => c.query(`UPDATE users SET name = 'Renamed by hand' WHERE user_id = $1`, [userId]));
      expect(
        (await findUserByCommunicationMethod(db.pool, { channel: 'email', code: 'kept@globex.com' }))?.userId,
      ).toBe(userId);
    });
  });

  describe("the tenant's admins", () => {
    it('see and administer a person their connection created with no access yet, which other tenants cannot', async () => {
      const created = await createUser('no-access-yet@acme.com');
      expect(created.status).toBe(201);
      const userId = Number(created.body.id);
      const seen = await asSecurityAdmin(
        async (c) =>
          (
            await c.query(
              `SELECT u.user_id, ucm.code FROM users u
         JOIN user_communication_methods ucm ON ucm.user_id = u.user_id AND ucm.deleted_at IS NULL
         WHERE u.user_id = $1`,
              [userId],
            )
          ).rows,
      );
      expect(seen).toEqual([{ user_id: String(userId), code: 'no-access-yet@acme.com' }]);

      const globexAdmin = await makeUser(
        'GlobexSecurity2',
        'security2@globex.example',
        db.ids.tenants.globex,
        'security',
      );
      const hidden = await withUser(
        appRls,
        { userId: globexAdmin },
        async (c) => (await c.query(`SELECT 1 FROM users WHERE user_id = $1`, [userId])).rows,
      );
      expect(hidden).toEqual([]);
    });
  });

  describe('removing a connection while it has people turned off', () => {
    it('leaves someone with access elsewhere without access here, and someone with none listed as deactivated with their access kept', async () => {
      const { globex } = db.ids.tenants;
      const admin = await makeUser('GlobexSecurity3', 'sec3@admins-globex.example', globex, 'security');
      const [ad] = await asAppInit<{ id: string }>(
        `SELECT auth_domain_id AS id FROM auth_domains WHERE tenant_id = $1`,
        [globex],
      );
      const asAdmin = <T>(fn: (c: pg.PoolClient) => Promise<T>) => withUser(appRls, { userId: admin }, fn);
      const id = await asAdmin((c) => createScimConnection(c, Number(ad!.id)));
      const token = (await asAdmin((c) => issueScimToken(c, id))).token;
      const make = async (address: string) => {
        const userId = Number(
          (await call('POST', '/scim/v2/Users', { userName: address, displayName: address }, { token })).body.id,
        );
        await asAppInit(
          `INSERT INTO user_roles (user_id, role_id, tenant_id) SELECT $1, role_id, $2 FROM roles WHERE name = 'user'`,
          [userId, globex],
        );
        return userId;
      };
      const elsewhere = await make('elsewhere@globex.com');
      await asAppInit(
        `INSERT INTO user_roles (user_id, role_id, tenant_id) SELECT $1, role_id, $2 FROM roles WHERE name = 'user'`,
        [elsewhere, db.ids.tenants.acme],
      );
      const onlyHere = await make('only-globex@globex.com');
      for (const userId of [elsewhere, onlyHere]) {
        const off = await call(
          'PATCH',
          `/scim/v2/Users/${userId}`,
          { Operations: [{ op: 'replace', path: 'active', value: false }] },
          { token },
        );
        expect(off.status).toBe(200);
      }

      await asAdmin((c) => removeScimConnection(c, id, provider));

      const state = async (userId: number) =>
        (
          await asAppInit<{ off: boolean; here: number }>(
            `SELECT u.deleted_at IS NOT NULL AS off,
                    (SELECT count(*)::int FROM user_roles ur WHERE ur.user_id = u.user_id AND ur.tenant_id = $2 AND ur.deleted_at IS NULL) AS here
             FROM users u WHERE u.user_id = $1`,
            [userId, globex],
          )
        )[0];
      expect(await state(elsewhere)).toEqual({ off: false, here: 0 });
      expect(await state(onlyHere)).toEqual({ off: true, here: 1 });
      // Unmanaged now: the admin can turn them back on by hand.
      await asAdmin((c) => c.query(`UPDATE users SET deleted_at = NULL WHERE user_id = $1`, [onlyHere]));
      expect(await state(onlyHere)).toEqual({ off: false, here: 1 });
    });
  });
});
