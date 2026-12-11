import type { Pool, PoolClient } from 'pg';
import { withTransaction } from '@smplcty/db';
import { InvalidInputError, UserNotFoundError } from './errors.js';
import { noopLogger } from './internal/noop-logger.js';
import { selectActiveRole } from './internal/select-active-role.js';
import { setIdentityContext } from './set-helpers.js';
import type { SessionContext, UserAuth, WithSessionOptions } from './types.js';

const RESOLVE_USER = `
  SELECT roles AS "roles", default_role AS "defaultRole", privileges AS "privileges"
  FROM resolve_user($1)
`;

interface ResolvedRow {
  roles: string[];
  defaultRole: string | null;
  privileges: string[];
}

/**
 * Run background work as a specific person, with no session: a job the user
 * started (an export, a send) that must see exactly what they would see.
 *
 * Opens a `@smplcty/db` transaction, reads the roles and privileges the user
 * holds **now** (`resolve_user`), picks the active role as `withSession`
 * does, sets the identity GUCs, runs the scope hook, then the callback. A job
 * holds only the user's id, never a token, so nothing it stores is a
 * credential and nothing expires under it. A user deactivated since the job
 * was queued is refused; a role removed since is simply not held, so RLS
 * shows what the user can see today.
 *
 * `app.session_id` is `user:<id>`, so audit can tell a job from a request.
 *
 * @example
 * ```ts
 * await withUser(pool, { userId: job.userId }, async (client, ctx) => {
 *   const { rows } = await client.query('SELECT * FROM widgets'); // as the user
 * }, { scope: flatTenantScope() });
 * ```
 *
 * @throws {UserNotFoundError}  If no live human user has that id.
 * @throws {RoleNotHeldError}   If `roleName` is given but not held.
 * @throws {InvalidInputError}  If `userId` is not a positive integer.
 */
export async function withUser<TRole extends string = string, T = unknown>(
  pool: Pool,
  auth: UserAuth<TRole>,
  fn: (client: PoolClient, ctx: SessionContext<TRole>) => Promise<T>,
  options: WithSessionOptions<TRole> = {},
): Promise<T> {
  const { userId } = auth;
  if (!Number.isInteger(userId) || userId <= 0) {
    throw new InvalidInputError('userId must be a positive integer');
  }
  const log = options.logger ?? noopLogger;

  return withTransaction(pool, async (client) => {
    const { rows } = await client.query<ResolvedRow>(RESOLVE_USER, [userId]);
    const row = rows[0];
    if (!row) {
      log.warn({ userId }, 'user not found');
      throw new UserNotFoundError(userId);
    }

    const ctx: SessionContext<TRole> = {
      userId,
      activeRole: selectActiveRole(row.roles, row.defaultRole, auth.roleName),
      roles: row.roles as TRole[],
      privileges: row.privileges,
      viewerId: null,
      viewTenantId: null,
    };

    await setIdentityContext(client, {
      actorId: userId,
      sessionId: `user:${userId}`,
      activeRole: ctx.activeRole,
      privileges: ctx.privileges,
    });
    await options.scope?.(client, ctx);

    return fn(client, ctx);
  });
}
