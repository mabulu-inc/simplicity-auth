---
title: SCIM provisioning
description: Let a tenant's identity provider create, update and deactivate its people, and push its groups, over SCIM 2.0.
---

A tenant that signs in through its own identity provider (an `auth_domains` row)
can have that provider keep its people current too, over SCIM 2.0 (RFC 7643,
RFC 7644). Then:

- a person assigned to the app in the IdP can sign in without anyone creating
  them by hand first;
- a new name or address follows them;
- a person disabled or removed in the IdP loses the account, **and every open
  session**, at the IdP's next sync. Entra syncs every 40 minutes, which is the
  offboarding delay to tell a customer.

The IdP's groups and their members are stored and handed to the app, which
decides what a group grants. **The library grants no access of its own.**

## What you do

### 1. Migrate, and keep the connection's principal out of your user lists

The tables arrive with auth's schema. Each SCIM connection acts as its own
service user (`kind = 'service'`) holding `security` in its tenant. That grant is
a real `user_roles` row, so any screen that lists a tenant's users or role
grants must exclude `kind = 'service'`.

### 2. Mount the endpoint

```ts
import { createScimHandlers } from '@smplcty/auth/scim';

const scim = createScimHandlers({
  pool, // the app_rls pool
  basePath: '/scim/v2',
  provider, // step 3
  beforeRequest: ({ connectionId }) => limiter.check(connectionId), // throw ScimRateLimitedError to answer 429
  onRequestFailure: (f) => recordForTenantAdmins(f), // why the IdP's requests were refused
});

// Hono. Rate-limit by caller address in front of it.
app.all('/scim/v2/*', rateLimitByIp, (c) => scim.handle(c.req.raw).then((r) => r ?? c.notFound()));
```

The customer's IT admin enters `https://<your app>/scim/v2` as the tenant URL
and a token from step 4.

### 3. Write the provider

The provider runs inside the transaction of the write that caused it, as the
connection's principal, so a person never exists without the access you give
them, and your writes are attributed to the connection. Throw
`ScimRefusedError` to refuse: nothing is written, and your message reaches the
IdP as the error `detail`. Any other error is answered as an opaque `500`.

```ts
import { ScimRefusedError, type ScimProvider } from '@smplcty/auth/scim';

const provider: ScimProvider = {
  // A person the connection created (not one it adopted, who keeps their access).
  // They may have no access yet: over SCIM a person always exists before they join a group.
  async userCreated({ db, tenantId, userId }) {},

  // A group's members changed, whatever caused it.
  async membershipChanged({ db, tenantId, groupId, displayName, added, removed }) {
    const roleId = await roleForGroup(db, groupId); // your mapping, set on your admin screen
    if (!roleId) return;
    for (const userId of added) await grant(db, userId, roleId, tenantId);
    for (const userId of removed) await revoke(db, userId, roleId, tenantId);
  },

  // A security admin removed the connection: decide what its groups' access becomes.
  async connectionRemoved({ db, tenantId, groups }) {},

  // Optional. Runs first in every write's transaction, before the library locks anything:
  // take here any lock your own access writes take first, so both keep one lock order.
  async writeStarted({ db, tenantId }) {},

  // Optional. A person the connection had turned off is back, with the access it withdrew.
  // Group changes for them were not passed on meanwhile, so bring group access up to date.
  async userReactivated({ db, tenantId, userId }) {},
};
```

### 4. Build the admin screens

Only a tenant's `security` admin sets up a connection. Call these with that
admin's RLS client (inside `withSession`):

```ts
import { createScimConnection, issueScimToken, removeScimConnection } from '@smplcty/auth/scim';

const connectionId = await createScimConnection(client, authDomainId); // one per auth domain
const { tokenId, token } = await issueScimToken(client, connectionId); // show once; stored as a hash
await removeScimConnection(client, connectionId, provider); // people stay, unmanaged and active
```

A connection holds at most two live tokens, so an admin can issue a new one,
update the IdP, then revoke the old one. Tokens never expire on their own.
Everything else is a plain query against the tables, under RLS:

| To show | Query |
| --- | --- |
| A connection and its auth domain | `scim_connections` |
| When each token was created and last used | `scim_tokens` (`created_at`, `last_used_at`); the IdP's last call is the latest `last_used_at` |
| Revoke a token | `UPDATE scim_tokens SET deleted_at = now() WHERE scim_token_id = $1` |
| Who is managed, and by which connection | `scim_user_links` (live rows) |
| A connection's groups and members | `scim_groups`, `scim_group_members` |

While a person is managed, show their name, active state and addresses at the
connection's domains as read-only. The database refuses any other writer's
change to them, your own admin routes included, because the IdP would undo it at
its next sync. Their access stays yours to edit, which is also how an admin cuts
one person off without waiting for the IdP.

## What a connection may touch

- **The tenant comes from the token,** never from the request.
- **Only addresses at email domains its tenant has verified, and that no other
  tenant has verified.** Any other `userName` is refused before any lookup. A
  `userName` at another domain (say an `onmicrosoft.com` UPN) gets a `400` whose
  detail tells the admin to map `userName` from the mail attribute.
- **A SCIM token alone never gets a session.** Everything it can create is an
  address only the organization's mailboxes or IdP can sign in as. Phone numbers
  are accepted and ignored, because a phone number is a sign-in channel.
- **It sees the people it manages, and the unmanaged people it could adopt:**
  those with a live address at one of its domains and a role in its tenant.
  Deactivated people are included, so the IdP can reactivate them. Anyone else
  is `404`. An address held by someone it cannot see is `409 uniqueness`, without
  saying who.
- **The first write to a person claims them.** Matching by filter does not. That
  is how people who existed before SCIM get adopted. A create whose addresses
  already belong to one person it could adopt adopts that person instead; addresses
  that belong to two people are `409 uniqueness`.
- **Turning someone off applies to the connection's tenant only.** `active: false`
  withdraws their roles in that tenant and ends every session. The account is
  deactivated too only when no role is left anywhere, so access another tenant
  gave stays. Turning them back on restores exactly the roles withdrawn. While a
  person is off, the database refuses any role for them in that tenant, and
  `membershipChanged` never names them. Removing the connection leaves someone it turned
  off without access in its tenant if they have access elsewhere; if that was
  their only access, their roles there come back and their account stays
  deactivated, so an admin can turn them back on by hand.
- **`DELETE` means the identity is gone from the tenant:** roles there withdrawn
  for good, sessions ended, addresses at the connection's domains retired, no
  longer managed; the account is deactivated only if no role is left anywhere.
  Afterwards the id is `404`, and the address can be provisioned again as a new
  person.
- **Leaving an attribute out never removes it or deactivates.** Sending one
  replaces what the client sent before.

The tenant boundary holds in the database: requests run on the RLS pool as the
connection's principal, so a bug in a handler cannot reach another tenant's
people.

## The protocol

| Resource | Operations |
| --- | --- |
| `Users`, `Groups` | `GET` by id, `GET` list, `POST`, `PUT`, `PATCH`, `DELETE` |
| `ServiceProviderConfig`, `ResourceTypes`, `Schemas` | `GET` |

- Both `PUT` and `PATCH` are supported on both resources: Entra updates only by
  `PATCH`, and an Okta integration-wizard app only by `PUT`. Entra's requests are
  accepted with or without its `aadOptscim062020` flag.
- Filters: `eq` on `userName`, `externalId`, `emails.value` and
  `emails[type eq "work"].value` (Users) and `displayName` and `externalId`
  (Groups), alone or joined by `and`. `userName` and the `emails` forms match any
  of a person's email addresses. Anything else is
  `400 invalidFilter`. A lookup that matches nothing is `200` with an empty list.
- Paging: `startIndex` and `count`, at most `maxPageSize` (default 100) a page,
  in a stable order.
- Not supported: bulk, sort, change-password, ETags, nested groups.
- A group `PATCH` answers `204`. `excludedAttributes=members` is honored.
- Attributes the schema does not advertise (`title`, `phoneNumbers`, the
  enterprise extension) are accepted and ignored, so Entra's default mapping
  works unedited.
- Bounds: request bodies (`maxBodyBytes`, default 1 MiB) and members named in one
  request (`maxMembersPerRequest`, default 10,000).
