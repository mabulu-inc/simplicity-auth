import { describe, expect, it } from 'vitest';
import { ScimError } from '../src/scim/errors.js';
import { parseFilter } from '../src/scim/filter.js';
import {
  applyGroupPatch,
  applyUserPatch,
  applyUserReplace,
  displayNameOf,
  parsePatch,
  type UserState,
} from '../src/scim/model.js';

// The pure half of SCIM: filters, and how PATCH and PUT change a resource.
// The database half is in scim.test.ts.

const ada: UserState = {
  userName: 'ada@acme.com',
  displayName: 'Ada',
  name: { givenName: 'Ada', familyName: 'Lovelace' },
  emails: [{ value: 'ada@acme.com', type: 'work', primary: true }],
  externalId: 'ada',
  active: true,
};

describe('parseFilter', () => {
  it('reads eq clauses joined by and, attribute names in any casing', () => {
    expect(parseFilter('USERNAME eq "a@b.com" and externalId eq "x \\"y\\""', ['userName', 'externalId'])).toEqual([
      { attribute: 'userName', value: 'a@b.com' },
      { attribute: 'externalId', value: 'x "y"' },
    ]);
  });

  it('does not split on "and" inside a value', () => {
    expect(parseFilter('displayName eq "Sales and Marketing"', ['displayName'])).toEqual([
      { attribute: 'displayName', value: 'Sales and Marketing' },
    ]);
  });

  it('accepts a core-schema URN prefix', () => {
    expect(parseFilter('urn:ietf:params:scim:schemas:core:2.0:User:userName eq "a@b.com"', ['userName'])).toEqual([
      { attribute: 'userName', value: 'a@b.com' },
    ]);
  });
});

describe('PATCH on a user', () => {
  const patch = (Operations: unknown[]) => applyUserPatch(ada, parsePatch({ Operations }));

  it("takes Entra's path-less replace with dotted keys", () => {
    const next = patch([
      { op: 'replace', value: { 'name.givenName': 'Augusta', active: false, displayName: 'A. Ada' } },
    ]);
    expect(next).toMatchObject({
      name: { givenName: 'Augusta', familyName: 'Lovelace' },
      active: false,
      displayName: 'A. Ada',
    });
  });

  it('adds a work email through a filtered path when none exists', () => {
    const next = applyUserPatch(
      { userName: 'x@acme.com' },
      parsePatch({ Operations: [{ op: 'Add', path: 'emails[type eq "work"].value', value: 'x@acme.com' }] }),
    );
    expect(next.emails).toEqual([{ type: 'work', value: 'x@acme.com' }]);
  });

  it('ignores attributes it does not advertise, extensions included', () => {
    const next = patch([
      { op: 'replace', path: 'title', value: 'Countess' },
      { op: 'add', path: 'phoneNumbers[type eq "mobile"].value', value: '+15555550100' },
      { op: 'replace', path: 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department', value: 'Math' },
      {
        op: 'replace',
        value: { 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User': { department: 'Math' } },
      },
    ]);
    expect(next).toEqual(ada);
  });

  it('refuses a malformed operation', () => {
    expect(() => parsePatch({ Operations: [{ op: 'move', path: 'userName', value: 'x' }] })).toThrow(ScimError);
    expect(() => parsePatch({ Operations: [{ op: 'remove' }] })).toThrow(/needs a path/);
    expect(() => patch([{ op: 'remove', path: 'userName' }])).toThrow(/userName is required/);
  });
});

describe('PUT on a user', () => {
  it('leaves an attribute it omits, and replaces one it sends (contract 10)', () => {
    const next = applyUserReplace(ada, { userName: 'ada@acme.com', name: { givenName: 'Ada' } });
    expect(next.active).toBe(true);
    expect(next.displayName).toBe('Ada');
    expect(next.name).toEqual({ givenName: 'Ada' });
  });
});

describe('displayNameOf', () => {
  it('prefers displayName, then formatted, then given and family names', () => {
    expect(displayNameOf({ name: { givenName: 'Ada', familyName: 'Lovelace' } })).toBe('Ada Lovelace');
    expect(displayNameOf({ name: { formatted: 'Lady Ada' } })).toBe('Lady Ada');
    expect(displayNameOf({})).toBeNull();
  });
});

describe('PATCH on a group', () => {
  const group = { displayName: 'Eng', externalId: null, members: ['1', '2'] };

  it('replaces the member list, and removes all members on a bare remove', () => {
    expect(
      applyGroupPatch(group, parsePatch({ Operations: [{ op: 'replace', path: 'members', value: [{ value: '3' }] }] }))
        .members,
    ).toEqual(['3']);
    expect(applyGroupPatch(group, parsePatch({ Operations: [{ op: 'remove', path: 'members' }] })).members).toEqual([]);
  });

  it("takes a path-less rename alongside Entra's id", () => {
    const next = applyGroupPatch(
      group,
      parsePatch({ Operations: [{ op: 'Replace', value: { id: '9', displayName: 'Engineering' } }] }),
    );
    expect(next).toEqual({ ...group, displayName: 'Engineering' });
  });
});
