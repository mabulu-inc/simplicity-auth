import { ScimError } from './errors.js';
import { parseFilter, stripCoreUrn } from './filter.js';

// The User and Group attributes the library advertises, and how a PUT or a
// PATCH changes them. Pure: no database here. Anything not advertised
// (title, phoneNumbers, the enterprise extension, password) is accepted and
// ignored, because Entra's default mapping sends it and refusing it would fail
// every sync; nothing unadvertised is stored.

export interface ScimEmail {
  value: string;
  type?: string;
  primary?: boolean;
  display?: string;
}

export const NAME_PARTS = [
  'formatted',
  'familyName',
  'givenName',
  'middleName',
  'honorificPrefix',
  'honorificSuffix',
] as const;
export type ScimName = Partial<Record<(typeof NAME_PARTS)[number], string>>;

/** What the IdP wrote, stored in `scim_user_links.attributes` and read back as sent. */
export interface UserAttributes {
  userName?: string;
  name?: ScimName;
  displayName?: string;
  emails?: ScimEmail[];
}

export interface UserState extends UserAttributes {
  externalId?: string | null;
  active?: boolean;
}

export interface GroupState {
  displayName?: string;
  externalId?: string | null;
  /** Member ids as the client sent them (strings); validated against the database later. */
  members: string[];
}

export type PatchOp = 'add' | 'replace' | 'remove';

export interface PatchOperation {
  op: PatchOp;
  path?: string;
  value?: unknown;
}

const EMAIL_PARTS = ['value', 'type', 'primary', 'display'] as const;

function invalidValue(detail: string): ScimError {
  return new ScimError(400, detail, 'invalidValue');
}

function asString(value: unknown, attribute: string): string {
  if (typeof value !== 'string') throw invalidValue(`${attribute} must be a string.`);
  return value;
}

/** Entra sends `active` as the string "False" without its aadOptscim062020 flag. */
function asBoolean(value: unknown, attribute: string): boolean {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string' && /^(true|false)$/i.test(value)) return value.toLowerCase() === 'true';
  throw invalidValue(`${attribute} must be a boolean.`);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function canonical<T extends string>(name: string, names: readonly T[]): T | undefined {
  return names.find((n) => n.toLowerCase() === name.toLowerCase());
}

function asName(value: unknown): ScimName {
  if (!isObject(value)) throw invalidValue('name must be an object.');
  const name: ScimName = {};
  for (const [key, v] of Object.entries(value)) {
    const part = canonical(key, NAME_PARTS);
    if (part && v !== null && v !== undefined) name[part] = asString(v, `name.${part}`);
  }
  return name;
}

function asEmail(value: unknown): ScimEmail {
  if (!isObject(value)) throw invalidValue('Each email must be an object with a value.');
  const email: Partial<ScimEmail> = {};
  for (const [key, v] of Object.entries(value)) {
    const part = canonical(key, EMAIL_PARTS);
    if (!part || v === null || v === undefined) continue;
    if (part === 'primary') email.primary = asBoolean(v, 'emails.primary');
    else email[part] = asString(v, `emails.${part}`);
  }
  if (!email.value) throw invalidValue('Each email must have a value.');
  return email as ScimEmail;
}

function asEmails(value: unknown): ScimEmail[] {
  const list = Array.isArray(value) ? value : [value];
  return list.map(asEmail);
}

interface ParsedPath {
  attribute: string;
  filter?: { attribute: string; value: string };
  sub?: string;
}

const PATH = /^([A-Za-z][\w$-]*)(?:\[(.+)\])?(?:\.([A-Za-z][\w$-]*))?$/;

/** Parse an attribute path; `null` for a schema extension's (ignored). */
function parsePath(raw: string, filterAttributes: readonly string[]): ParsedPath | null {
  const path = stripCoreUrn(raw.trim());
  if (path.toLowerCase().startsWith('urn:')) return null;
  const m = PATH.exec(path);
  if (!m) throw new ScimError(400, `Unsupported path: ${raw}`, 'invalidPath');
  const parsed: ParsedPath = { attribute: m[1]! };
  if (m[2] !== undefined) {
    const clauses = parseFilter(m[2], filterAttributes);
    if (clauses.length !== 1) throw new ScimError(400, `Unsupported path: ${raw}`, 'invalidPath');
    parsed.filter = clauses[0]!;
  }
  if (m[3] !== undefined) parsed.sub = m[3];
  return parsed;
}

function normalizeOp(raw: unknown): PatchOp {
  const op = typeof raw === 'string' ? raw.toLowerCase() : '';
  if (op === 'add' || op === 'replace' || op === 'remove') return op;
  throw new ScimError(400, `Unsupported PATCH op: ${String(raw)}. Use add, replace or remove.`, 'invalidSyntax');
}

/** Read a PATCH body into operations, accepting Entra's capitalized ops. */
export function parsePatch(body: unknown): PatchOperation[] {
  if (!isObject(body) || !Array.isArray(body.Operations)) {
    throw new ScimError(400, 'A PATCH body needs an Operations array.', 'invalidSyntax');
  }
  return body.Operations.map((raw) => {
    if (!isObject(raw)) throw new ScimError(400, 'Each operation must be an object.', 'invalidSyntax');
    const op = normalizeOp(raw.op);
    const path = raw.path;
    if (path !== undefined && typeof path !== 'string') {
      throw new ScimError(400, 'An operation path must be a string.', 'invalidPath');
    }
    if (op === 'remove' && !path) throw new ScimError(400, 'A remove operation needs a path.', 'noTarget');
    if (op !== 'remove' && raw.value === undefined) {
      throw new ScimError(400, `An ${op} operation needs a value.`, 'invalidSyntax');
    }
    return { op, ...(path ? { path } : {}), value: raw.value };
  });
}

// ---------------------------------------------------------------------------
// Users

function matchesEmail(email: ScimEmail, filter: { attribute: string; value: string }): boolean {
  const actual = filter.attribute === 'type' ? email.type : email.value;
  return actual !== undefined && actual.toLowerCase() === filter.value.toLowerCase();
}

function applyEmailPath(state: UserState, op: PatchOp, path: ParsedPath, value: unknown): void {
  const emails = [...(state.emails ?? [])];
  const sub = path.sub ? canonical(path.sub, EMAIL_PARTS) : undefined;
  if (path.sub && !sub) return;

  if (!path.filter) {
    if (sub) throw new ScimError(400, 'Name the email to change, e.g. emails[type eq "work"].value.', 'invalidPath');
    if (op === 'remove') state.emails = [];
    else if (op === 'replace') state.emails = asEmails(value);
    else {
      for (const email of asEmails(value)) {
        const i = emails.findIndex((e) => e.value.toLowerCase() === email.value.toLowerCase());
        if (i >= 0) emails[i] = email;
        else emails.push(email);
      }
      state.emails = emails;
    }
    return;
  }

  const filter = path.filter;
  if (op === 'remove') {
    // Removing an email's value removes the email.
    state.emails = emails.filter((e) => !matchesEmail(e, filter));
    return;
  }
  const matched = emails.filter((e) => matchesEmail(e, filter));
  if (matched.length === 0) {
    const created: Partial<ScimEmail> = sub ? {} : asEmail(value);
    if (sub === 'primary') created.primary = asBoolean(value, 'emails.primary');
    else if (sub) created[sub] = asString(value, `emails.${sub}`);
    if (filter.attribute === 'type' && created.type === undefined) created.type = filter.value;
    if (filter.attribute === 'value' && created.value === undefined) created.value = filter.value;
    if (!created.value) return; // e.g. setting the type of an email that does not exist
    emails.push(created as ScimEmail);
  } else {
    for (const email of matched) {
      const i = emails.indexOf(email);
      if (!sub) emails[i] = { ...email, ...asEmail(value) };
      else if (sub === 'primary') emails[i] = { ...email, primary: asBoolean(value, 'emails.primary') };
      else emails[i] = { ...email, [sub]: asString(value, `emails.${sub}`) };
    }
  }
  state.emails = emails;
}

/** Apply one attribute change to a user. Unadvertised attributes are ignored. */
function applyUserPath(state: UserState, op: PatchOp, rawPath: string, value: unknown): void {
  const path = parsePath(rawPath, ['type', 'value']);
  if (!path) return;
  switch (path.attribute.toLowerCase()) {
    case 'username':
      if (op === 'remove' || value === null) throw invalidValue('userName is required.');
      state.userName = asString(value, 'userName');
      return;
    case 'displayname':
      if (op === 'remove' || value === null) delete state.displayName;
      else state.displayName = asString(value, 'displayName');
      return;
    case 'externalid':
      if (op === 'remove' || value === null) state.externalId = null;
      else state.externalId = asString(value, 'externalId');
      return;
    case 'active':
      // Leaving active out never deactivates; removing it does nothing either.
      if (op !== 'remove' && value !== null) state.active = asBoolean(value, 'active');
      return;
    case 'name': {
      if (path.sub) {
        const part = canonical(path.sub, NAME_PARTS);
        if (!part) return;
        const name = { ...(state.name ?? {}) };
        if (op === 'remove' || value === null) delete name[part];
        else name[part] = asString(value, `name.${part}`);
        state.name = name;
      } else if (op === 'remove' || value === null) {
        delete state.name;
      } else if (op === 'replace') {
        state.name = asName(value);
      } else {
        state.name = { ...(state.name ?? {}), ...asName(value) };
      }
      return;
    }
    case 'emails':
      if (value === null && op !== 'remove') state.emails = [];
      else applyEmailPath(state, op, path, value);
      return;
    default:
      return;
  }
}

/**
 * A user after a `PUT` or `POST` body: every advertised attribute the body
 * carries replaces the client's previous value; one it leaves out stays as it
 * was (contract 10). An explicit `null` removes.
 */
export function applyUserReplace(prev: UserState, body: unknown): UserState {
  if (!isObject(body)) throw new ScimError(400, 'The body must be a User object.', 'invalidSyntax');
  const next: UserState = structuredClone(prev);
  for (const [key, value] of Object.entries(body)) {
    if (value === undefined) continue;
    applyUserPath(next, value === null ? 'remove' : 'replace', key, value);
  }
  return next;
}

/** A user after a `PATCH`, accepting both of Entra's forms and Okta's. */
export function applyUserPatch(prev: UserState, operations: PatchOperation[]): UserState {
  const next: UserState = structuredClone(prev);
  for (const { op, path, value } of operations) {
    if (path) {
      applyUserPath(next, op, path, value);
    } else {
      // A path-less add or replace: each key is a path, e.g. {"name.givenName": "Ada"}.
      if (!isObject(value)) throw new ScimError(400, 'A PATCH without a path needs an object value.', 'invalidSyntax');
      for (const [key, v] of Object.entries(value)) applyUserPath(next, op, key, v);
    }
  }
  return next;
}

/** The name to store on `users.name`, or null when the IdP sent none. */
export function displayNameOf(state: UserAttributes): string | null {
  if (state.displayName) return state.displayName;
  if (state.name?.formatted) return state.name.formatted;
  const joined = [state.name?.givenName, state.name?.familyName].filter(Boolean).join(' ');
  return joined || null;
}

/** Every address the client sent: userName first, then each email. */
export function addressesOf(state: UserAttributes): string[] {
  const all = [state.userName, ...(state.emails ?? []).map((e) => e.value)].filter((a): a is string => !!a);
  const seen = new Set<string>();
  return all.filter((a) => {
    const key = a.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function attributesOf(state: UserState): UserAttributes {
  const attributes: UserAttributes = {};
  if (state.userName !== undefined) attributes.userName = state.userName;
  if (state.name !== undefined) attributes.name = state.name;
  if (state.displayName !== undefined) attributes.displayName = state.displayName;
  if (state.emails !== undefined) attributes.emails = state.emails;
  return attributes;
}

// ---------------------------------------------------------------------------
// Groups

function memberIds(value: unknown): string[] {
  const list = Array.isArray(value) ? value : [value];
  return list.map((m) => {
    const id = isObject(m) ? m.value : m;
    if (typeof id === 'string' && id.trim()) return id.trim();
    if (typeof id === 'number' && Number.isInteger(id)) return String(id);
    throw invalidValue('Each member must have a value: the id of a User.');
  });
}

function unique(ids: string[]): string[] {
  return [...new Set(ids)];
}

function applyGroupPath(state: GroupState, op: PatchOp, rawPath: string, value: unknown): void {
  const path = parsePath(rawPath, ['value']);
  if (!path) return;
  switch (path.attribute.toLowerCase()) {
    case 'displayname':
      if (op === 'remove' || value === null) throw invalidValue('displayName is required.');
      state.displayName = asString(value, 'displayName');
      return;
    case 'externalid':
      if (op === 'remove' || value === null) state.externalId = null;
      else state.externalId = asString(value, 'externalId');
      return;
    case 'members': {
      if (path.sub) return;
      if (path.filter) {
        if (op === 'remove') state.members = state.members.filter((id) => id !== path.filter!.value);
        else state.members = unique([...state.members, path.filter.value]);
        return;
      }
      if (op === 'remove') {
        // Entra's form names the members in value; without one, every member goes.
        if (value === undefined || value === null) state.members = [];
        else {
          const removed = new Set(memberIds(value));
          state.members = state.members.filter((id) => !removed.has(id));
        }
      } else if (op === 'replace') {
        state.members = value === null ? [] : unique(memberIds(value));
      } else {
        state.members = unique([...state.members, ...memberIds(value)]);
      }
      return;
    }
    default:
      return;
  }
}

/** A group after a `PUT` or `POST` body (same rule as users: absent stays, present replaces). */
export function applyGroupReplace(prev: GroupState, body: unknown): GroupState {
  if (!isObject(body)) throw new ScimError(400, 'The body must be a Group object.', 'invalidSyntax');
  const next: GroupState = structuredClone(prev);
  for (const [key, value] of Object.entries(body)) {
    if (value === undefined) continue;
    applyGroupPath(next, value === null ? 'remove' : 'replace', key, value);
  }
  return next;
}

export function applyGroupPatch(prev: GroupState, operations: PatchOperation[]): GroupState {
  const next: GroupState = structuredClone(prev);
  for (const { op, path, value } of operations) {
    if (path) {
      applyGroupPath(next, op, path, value);
    } else {
      if (!isObject(value)) throw new ScimError(400, 'A PATCH without a path needs an object value.', 'invalidSyntax');
      for (const [key, v] of Object.entries(value)) applyGroupPath(next, op, key, v);
    }
  }
  return next;
}
