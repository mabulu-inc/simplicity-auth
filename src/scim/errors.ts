import { AuthError } from '../errors.js';

/** The `scimType` values RFC 7644 §3.12 defines. */
export type ScimType =
  | 'invalidFilter'
  | 'tooMany'
  | 'uniqueness'
  | 'mutability'
  | 'invalidSyntax'
  | 'invalidPath'
  | 'noTarget'
  | 'invalidValue'
  | 'invalidVers'
  | 'sensitive';

/**
 * A request the SCIM endpoint answers with an error. `detail` reaches the
 * customer's IT admin through their identity provider's log, so it is written
 * for them and never describes another tenant.
 */
export class ScimError extends AuthError {
  override readonly name: string = 'ScimError';
  override readonly code: string = 'SCIM_ERROR';
  readonly status: number;
  readonly scimType?: ScimType;

  constructor(status: number, detail: string, scimType?: ScimType) {
    super(detail);
    this.status = status;
    if (scimType !== undefined) this.scimType = scimType;
  }
}

/**
 * Thrown by a {@link ScimProvider} to refuse the write that called it. Nothing
 * is written, and the message reaches the identity provider as the error
 * `detail` (`400`). Any other error a provider throws is answered as an opaque
 * `500`, so internals never reach the IdP.
 */
export class ScimRefusedError extends ScimError {
  override readonly name = 'ScimRefusedError';
  override readonly code = 'SCIM_REFUSED' as const;

  constructor(detail: string) {
    super(400, detail);
  }
}

/**
 * Thrown by `beforeRequest` to turn a request away as `429`, with
 * `Retry-After` in whole seconds (Okta honors only integer seconds, and
 * otherwise backs off for five minutes, doubling).
 */
export class ScimRateLimitedError extends ScimError {
  override readonly name = 'ScimRateLimitedError';
  override readonly code = 'SCIM_RATE_LIMITED' as const;
  readonly retryAfterSeconds: number;

  constructor(retryAfterSeconds: number, detail = 'Too many requests. Retry later.') {
    super(429, detail);
    this.retryAfterSeconds = Math.max(1, Math.ceil(retryAfterSeconds));
  }
}
