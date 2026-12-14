import { withTransaction } from '@smplcty/db';
import { hashToken } from '../internal/hash-token.js';
import { noopLogger } from '../internal/noop-logger.js';
import { setActorId, setSessionId } from '../set-helpers.js';
import { ScimError, ScimRateLimitedError } from './errors.js';
import { createGroup, deleteGroup, getGroup, listGroups, patchGroup, replaceGroup } from './groups.js';
import { ERROR_SCHEMA, listResponse, resourceTypes, schemas, serviceProviderConfig } from './schemas.js';
import type { ScimHandlers, ScimHandlersConfig } from './types.js';
import {
  createUser,
  deleteUser,
  getUser,
  listUsers,
  patchUser,
  providerContext,
  replaceUser,
  type RequestContext,
} from './users.js';

const CONTENT_TYPE = 'application/scim+json';
const DEFAULT_MAX_PAGE_SIZE = 100;
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
const DEFAULT_MAX_MEMBERS = 10_000;

interface Connection {
  connectionId: number;
  principalUserId: number;
  tenantId: number;
  authDomainId: number;
}

function scimJson(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': CONTENT_TYPE, ...headers } });
}

function errorResponse(error: ScimError): Response {
  const headers: Record<string, string> = {};
  if (error instanceof ScimRateLimitedError) headers['retry-after'] = String(error.retryAfterSeconds);
  if (error.status === 401) headers['www-authenticate'] = 'Bearer';
  return scimJson(
    {
      schemas: [ERROR_SCHEMA],
      status: String(error.status),
      ...(error.scimType ? { scimType: error.scimType } : {}),
      detail: error.message,
    },
    error.status,
    headers,
  );
}

/** Map anything thrown to the SCIM error the IdP receives. Internals never reach it. */
function toScimError(err: unknown): ScimError {
  if (err instanceof ScimError) return err;
  const code = (err as { code?: unknown } | null)?.code;
  // A concurrent write won the unique index the pre-checks look at.
  if (code === '23505') return new ScimError(409, 'That value is already in use.', 'uniqueness');
  if (code === '42501') return new ScimError(403, 'This connection may not make that change.');
  return new ScimError(500, 'Internal error.');
}

function bearerToken(request: Request): string | null {
  const header = request.headers.get('authorization');
  const m = header ? /^Bearer\s+(\S+)\s*$/i.exec(header) : null;
  return m ? m[1]! : null;
}

async function readBody(request: Request, maxBytes: number): Promise<unknown> {
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new ScimError(413, `The request body is larger than ${maxBytes} bytes.`);
  }
  const text = await request.text();
  if (Buffer.byteLength(text) > maxBytes)
    throw new ScimError(413, `The request body is larger than ${maxBytes} bytes.`);
  try {
    return JSON.parse(text);
  } catch {
    throw new ScimError(400, 'The request body is not valid JSON.', 'invalidSyntax');
  }
}

/**
 * The SCIM 2.0 endpoint (RFC 7643, RFC 7644): Web-standard handlers an app
 * mounts under `basePath`, after its own per-address rate limit.
 *
 * Each request's bearer token names one connection, and with it the tenant;
 * nothing else in the request does. The request then runs in one transaction
 * on the RLS pool as that connection's own service principal, so the
 * database bounds it to the tenant and attributes every write to the
 * connection. The app's {@link ScimProvider} runs inside that transaction.
 *
 * ```ts
 * const scim = createScimHandlers({ pool, basePath: '/scim/v2', provider });
 * app.all('/scim/v2/*', (c) => scim.handle(c.req.raw));
 * ```
 */
export function createScimHandlers(config: ScimHandlersConfig): ScimHandlers {
  const basePath = config.basePath.replace(/\/+$/, '');
  if (!basePath.startsWith('/')) throw new Error('createScimHandlers: basePath must be a path, e.g. /scim/v2');
  const maxPageSize = config.maxPageSize ?? DEFAULT_MAX_PAGE_SIZE;
  const maxBodyBytes = config.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const maxMembersPerRequest = config.maxMembersPerRequest ?? DEFAULT_MAX_MEMBERS;
  const log = config.logger ?? noopLogger;

  // Its own transaction, so "last used" is recorded even when the request fails.
  async function authenticate(request: Request): Promise<Connection | null> {
    const token = bearerToken(request);
    if (!token) return null;
    const { rows } = await withTransaction(config.pool, (client) =>
      client.query<{ connectionId: string; principalUserId: string; tenantId: string; authDomainId: string }>(
        `SELECT scim_connection_id AS "connectionId", principal_user_id AS "principalUserId",
                tenant_id AS "tenantId", auth_domain_id AS "authDomainId"
         FROM auth_scim_authenticate($1)`,
        [hashToken(token)],
      ),
    );
    const row = rows[0];
    if (!row) return null;
    return {
      connectionId: Number(row.connectionId),
      principalUserId: Number(row.principalUserId),
      tenantId: Number(row.tenantId),
      authDomainId: Number(row.authDomainId),
    };
  }

  async function route(request: Request, url: URL, segments: string[], connection: Connection): Promise<Response> {
    const baseUrl = `${url.origin}${basePath}`;
    const method = request.method.toUpperCase();
    const [resource, id, ...rest] = segments;
    if (rest.length > 0) throw new ScimError(404, 'Not found.');

    // Discovery: what is implemented, read without a transaction.
    if (method === 'GET' && resource === 'ServiceProviderConfig' && id === undefined) {
      return scimJson(serviceProviderConfig(baseUrl, maxPageSize));
    }
    if (method === 'GET' && (resource === 'ResourceTypes' || resource === 'Schemas')) {
      const all = resource === 'ResourceTypes' ? resourceTypes(baseUrl) : schemas(baseUrl);
      if (id === undefined) return scimJson(listResponse(Object.values(all)));
      const one = all[decodeURIComponent(id)];
      if (!one) throw new ScimError(404, `${resource}/${id} not found.`);
      return scimJson(one);
    }
    if (resource !== 'Users' && resource !== 'Groups') throw new ScimError(404, 'Not found.');

    const body =
      method === 'POST' || method === 'PUT' || method === 'PATCH' ? await readBody(request, maxBodyBytes) : undefined;
    const users = resource === 'Users';
    const target = id === undefined ? undefined : decodeURIComponent(id);

    return withTransaction(config.pool, async (db) => {
      await setActorId(db, connection.principalUserId);
      await setSessionId(db, `scim:${connection.connectionId}`);
      const ctx: RequestContext = {
        db,
        connectionId: connection.connectionId,
        tenantId: connection.tenantId,
        authDomainId: connection.authDomainId,
        baseUrl,
        provider: config.provider,
        maxPageSize,
        maxMembersPerRequest,
      };
      if (method !== 'GET') await config.provider.writeStarted?.(providerContext(ctx));
      if (target === undefined) {
        if (method === 'GET')
          return scimJson(users ? await listUsers(ctx, url.searchParams) : await listGroups(ctx, url.searchParams));
        if (method === 'POST') {
          const created = (users ? await createUser(ctx, body) : await createGroup(ctx, body)) as {
            meta: { location: string };
          };
          return scimJson(created, 201, { location: created.meta.location });
        }
      } else {
        switch (method) {
          case 'GET':
            return scimJson(users ? await getUser(ctx, target) : await getGroup(ctx, target, url.searchParams));
          case 'PUT':
            return scimJson(users ? await replaceUser(ctx, target, body) : await replaceGroup(ctx, target, body));
          case 'PATCH':
            if (users) return scimJson(await patchUser(ctx, target, body));
            await patchGroup(ctx, target, body);
            return new Response(null, { status: 204 });
          case 'DELETE':
            await (users ? deleteUser(ctx, target) : deleteGroup(ctx, target));
            return new Response(null, { status: 204 });
        }
      }
      throw new ScimError(405, `${method} is not supported here.`);
    });
  }

  async function handle(request: Request): Promise<Response | null> {
    const url = new URL(request.url);
    // Match the path only: Entra's aadOptscim062020 flag arrives in the query string.
    if (url.pathname !== basePath && !url.pathname.startsWith(`${basePath}/`)) return null;
    const segments = url.pathname.slice(basePath.length).split('/').filter(Boolean);

    let connection: Connection | null;
    try {
      connection = await authenticate(request);
    } catch (err) {
      log.error({ err }, 'scim: token lookup failed');
      return errorResponse(new ScimError(500, 'Internal error.'));
    }
    if (!connection) return errorResponse(new ScimError(401, 'Missing, unknown or revoked bearer token.'));

    try {
      await config.beforeRequest?.({
        request,
        connectionId: connection.connectionId,
        tenantId: connection.tenantId,
        authDomainId: connection.authDomainId,
      });
      return await route(request, url, segments, connection);
    } catch (err) {
      const error = toScimError(err);
      if (error.status >= 500) log.error({ err, connectionId: connection.connectionId }, 'scim: request failed');
      if (config.onRequestFailure) {
        try {
          await config.onRequestFailure({
            connectionId: connection.connectionId,
            tenantId: connection.tenantId,
            authDomainId: connection.authDomainId,
            status: error.status,
            ...(error.scimType ? { scimType: error.scimType } : {}),
            detail: error.message,
            error: err,
            request,
          });
        } catch (hookErr) {
          log.warn({ err: hookErr }, 'scim: onRequestFailure threw');
        }
      }
      return errorResponse(error);
    }
  }

  return { handle };
}
