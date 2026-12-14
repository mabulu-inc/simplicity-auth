/**
 * `@smplcty/auth/scim` — SCIM 2.0 provisioning: a tenant's identity provider
 * creates, updates and deactivates its people, and pushes its groups.
 *
 * - {@link createScimHandlers}: the endpoint the app mounts.
 * - {@link ScimProvider}: the app's side, deciding what access a person gets.
 * - {@link createScimConnection}, {@link issueScimToken},
 *   {@link removeScimConnection}: what the app's admin screens call.
 */
export { createScimHandlers } from './handlers.js';
export { createScimConnection, issueScimToken, removeScimConnection, MAX_LIVE_SCIM_TOKENS } from './admin.js';
export { ScimError, ScimRefusedError, ScimRateLimitedError, type ScimType } from './errors.js';
export type {
  ScimConnectionContext,
  ScimGroupSummary,
  ScimHandlers,
  ScimHandlersConfig,
  ScimProvider,
  ScimRequestFailure,
} from './types.js';
