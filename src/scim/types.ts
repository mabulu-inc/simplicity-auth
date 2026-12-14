import type { Pool } from 'pg';
import type { Logger, Queryable } from '../types.js';
import type { ScimType } from './errors.js';

/** Who a SCIM write is for: the connection whose token the request carried. */
export interface ScimConnectionContext {
  /** The open transaction, running as the connection's own service principal
   *  under RLS (it holds `security` in the tenant), so the app's writes here
   *  are attributed to the connection. */
  db: Queryable;
  tenantId: number;
  connectionId: number;
  authDomainId: number;
}

/** A SCIM group as the provider sees it. */
export interface ScimGroupSummary {
  groupId: number;
  displayName: string;
  /** `user_id`s of the group's members. */
  members: number[];
}

/**
 * The app's side of provisioning: what access a person gets. The library
 * grants none of its own. Every method runs inside the transaction of the
 * write that caused it, so a person never exists without the access the app
 * gives them, and membership never disagrees with the access it stands for.
 * Throw {@link ScimRefusedError} to refuse: nothing is written, and the message
 * reaches the identity provider.
 */
export interface ScimProvider {
  /** A connection created a person (not when it adopts an existing one, who
   *  keeps the access they have). The person may have no access yet: over
   *  SCIM a person is always created before they join any group. */
  userCreated(ctx: ScimConnectionContext & { userId: number }): void | Promise<void>;
  /** A group's members changed, whatever caused it: a member `PATCH`, a `PUT`
   *  that replaces the list, a group `DELETE` or a person's `DELETE`. */
  membershipChanged(
    ctx: ScimConnectionContext & { groupId: number; displayName: string; added: number[]; removed: number[] },
  ): void | Promise<void>;
  /** A security admin is removing the connection (`removeScimConnection`), so
   *  the app can decide what becomes of the access its groups gave. Runs as
   *  that admin, before the groups are ended. */
  connectionRemoved(ctx: ScimConnectionContext & { groups: ScimGroupSummary[] }): void | Promise<void>;
  /** Runs first in every write's transaction, before the library locks
   *  anything, so the app can take the locks its own writes take first and
   *  keep one lock order (one per tenant, say). Not called for reads. */
  writeStarted?(ctx: ScimConnectionContext): void | Promise<void>;
  /** The connection turned a person it had turned off back on, restoring the
   *  access it withdrew (contract 8). While they were off, membership changes
   *  for them were not passed on, so an app that gives access from groups
   *  brings theirs up to date here. */
  userReactivated?(ctx: ScimConnectionContext & { userId: number }): void | Promise<void>;
}

/** A request the SCIM endpoint refused, after its token was resolved. */
export interface ScimRequestFailure {
  connectionId: number;
  tenantId: number;
  authDomainId: number;
  /** The HTTP status answered. */
  status: number;
  scimType?: ScimType;
  /** The `detail` the identity provider received. */
  detail: string;
  /** What was thrown, for the app's own logs. */
  error: unknown;
  request: Request;
}

export interface ScimHandlersConfig {
  /** The RLS pool (`app_rls`). Every request runs on it as the connection's principal. */
  pool: Pool;
  /** The path the endpoint is mounted at, e.g. `/scim/v2`. Requests elsewhere get `null`. */
  basePath: string;
  provider: ScimProvider;
  /** Runs once the token is resolved and before any work: throw
   *  {@link ScimRateLimitedError} to answer `429`, e.g. a per-connection limit. */
  beforeRequest?(ctx: {
    request: Request;
    connectionId: number;
    tenantId: number;
    authDomainId: number;
  }): void | Promise<void>;
  /** Called for every refused request whose connection is known, so the app can
   *  show the tenant's admins why. A throw is logged and ignored. */
  onRequestFailure?(failure: ScimRequestFailure): void | Promise<void>;
  /** Largest page a list returns. Defaults to 100 (Okta pages by 100). */
  maxPageSize?: number;
  /** Largest request body, in bytes. Defaults to 1 MiB. */
  maxBodyBytes?: number;
  /** Most group members one request may name. Defaults to 10,000. */
  maxMembersPerRequest?: number;
  logger?: Logger;
}

export interface ScimHandlers {
  /** Answer any SCIM request under `basePath`; `null` for any other path. */
  handle(request: Request): Promise<Response | null>;
}
