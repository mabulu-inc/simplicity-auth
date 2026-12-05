---
title: Background work
description: withServiceContext and withUser — run background work as a service principal or as a person.
---

```ts
withServiceContext<T>(pool: Pool, serviceName: string, fn: (client: PoolClient) => Promise<T>): Promise<T>
```

Background writers (ingestion, transform workers, app-init) have no human
session, but audit attribution (`created_by`/`updated_by`, stamped from
`app.actor_id`) is NOT NULL. Run them as a named **service principal** — a
`users` row of `kind = 'service'` — so the actor is set and writes are
attributed:

```ts
await withServiceContext(pool, 'transform-worker', async (client) => {
  await client.query('INSERT INTO metrics (...) VALUES (...)'); // audited to the service
});
```

It opens a `@smplcty/db` transaction, looks up the `kind='service'` user by name,
sets `app.actor_id` (its `user_id`) and `app.session_id` (the service name, for
correlation), then runs `fn`. No active role or privileges — service principals
act through `current_user_id()` and RLS, not roles.

Throws `ServicePrincipalNotFoundError` if no `kind='service'` user has that name
(usually a missing seed), or `InvalidInputError` if `serviceName` is empty.

## Acting as a person

```ts
withUser<TRole, T>(pool: Pool, auth: { userId: number; roleName?: TRole }, fn: (client, ctx) => Promise<T>, options?: WithSessionOptions<TRole>): Promise<T>
```

A job a person started should see exactly what they would see. Queue their
`user_id`, not their session token: a token is a credential, and it can expire
before the job runs. `withUser` reads the roles and privileges the user holds
**when the job runs** (`resolve_user`), picks the active role exactly as
`withSession` does, sets the four identity GUCs (`app.session_id` is
`user:<id>`), runs the `scope` hook, then `fn`.

A user deactivated since the job was queued, an id that matches nobody, or a
service principal throws `UserNotFoundError` before `fn` runs. A role removed
since is simply not held, so RLS shows what the user can see today. Throws
`RoleNotHeldError` for a requested role the user lacks, and `InvalidInputError`
for an id that is not a positive integer.
