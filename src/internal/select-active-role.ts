import { RoleNotHeldError } from '../errors.js';

/**
 * Pick the active role from the roles a user holds:
 *   1. `requested` if given — must be held, else {@link RoleNotHeldError}.
 *   2. otherwise the sole role, if exactly one is held. `roles` is distinct by
 *      name, so the same role held in several tenants counts once.
 *   3. otherwise the default role, if any.
 *   4. otherwise none — a privilege-only request, which is not an error.
 */
export function selectActiveRole<TRole extends string>(
  roles: readonly string[],
  defaultRole: string | null,
  requested: TRole | undefined,
): TRole | null {
  if (requested !== undefined) {
    if (!roles.includes(requested)) throw new RoleNotHeldError(requested);
    return requested;
  }
  if (roles.length === 1) return roles[0] as TRole;
  return (defaultRole as TRole | null) ?? null;
}
