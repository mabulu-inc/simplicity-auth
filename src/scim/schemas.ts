// The discovery documents (RFC 7643 §5–7). They describe exactly what is
// implemented, because an IdP reads them to decide what to send.

export const USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User';
export const GROUP_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group';
export const LIST_RESPONSE = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
export const PATCH_OP = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
export const ERROR_SCHEMA = 'urn:ietf:params:scim:api:messages:2.0:Error';
const SPC_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig';
const RESOURCE_TYPE_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:ResourceType';
const SCHEMA_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Schema';

interface Attribute {
  name: string;
  type: 'string' | 'boolean' | 'complex' | 'reference';
  multiValued: boolean;
  description: string;
  required: boolean;
  caseExact: boolean;
  mutability: 'readOnly' | 'readWrite' | 'immutable' | 'writeOnly';
  returned: 'always' | 'never' | 'default' | 'request';
  uniqueness: 'none' | 'server' | 'global';
  subAttributes?: Attribute[];
  canonicalValues?: string[];
  referenceTypes?: string[];
}

function attr(name: string, description: string, overrides: Partial<Attribute> = {}): Attribute {
  return {
    name,
    type: 'string',
    multiValued: false,
    description,
    required: false,
    caseExact: false,
    mutability: 'readWrite',
    returned: 'default',
    uniqueness: 'none',
    ...overrides,
  };
}

const USER_ATTRIBUTES: Attribute[] = [
  attr('userName', "The person's sign-in email address, at a domain the organization has verified.", {
    required: true,
    uniqueness: 'server',
  }),
  attr('name', "The person's name.", {
    type: 'complex',
    subAttributes: [
      attr('formatted', 'The full name.'),
      attr('familyName', 'The family name.'),
      attr('givenName', 'The given name.'),
      attr('middleName', 'The middle name.'),
      attr('honorificPrefix', 'The honorific prefix.'),
      attr('honorificSuffix', 'The honorific suffix.'),
    ],
  }),
  attr('displayName', "The name shown for the person; also stored as the account's name."),
  attr('emails', 'Email addresses. Those at a verified domain are also sign-in addresses.', {
    type: 'complex',
    multiValued: true,
    subAttributes: [
      attr('value', 'The address.'),
      attr('type', 'The kind of address.', { canonicalValues: ['work', 'home', 'other'] }),
      attr('primary', 'Whether this is the primary address.', { type: 'boolean' }),
      attr('display', 'A label for the address.'),
    ],
  }),
  attr('active', 'Whether the account is active. False ends every session.', { type: 'boolean' }),
  attr('groups', 'The groups the person belongs to, from this connection.', {
    type: 'complex',
    multiValued: true,
    mutability: 'readOnly',
    subAttributes: [
      attr('value', 'The id of the group.', { mutability: 'readOnly' }),
      attr('display', 'The name of the group.', { mutability: 'readOnly' }),
    ],
  }),
];

const GROUP_ATTRIBUTES: Attribute[] = [
  attr('displayName', "The group's name, unique within this connection.", { required: true, uniqueness: 'server' }),
  attr('members', 'The people in the group. Groups are not nested.', {
    type: 'complex',
    multiValued: true,
    subAttributes: [
      attr('value', 'The id of a User.', { mutability: 'immutable', caseExact: true }),
      attr('display', "The member's name.", { mutability: 'readOnly' }),
    ],
  }),
];

export function serviceProviderConfig(baseUrl: string, maxPageSize: number): object {
  return {
    schemas: [SPC_SCHEMA],
    patch: { supported: true },
    bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
    filter: { supported: true, maxResults: maxPageSize },
    changePassword: { supported: false },
    sort: { supported: false },
    etag: { supported: false },
    authenticationSchemes: [
      {
        type: 'oauthbearertoken',
        name: 'Bearer token',
        description: 'A bearer token issued by the application for this connection.',
        primary: true,
      },
    ],
    meta: { resourceType: 'ServiceProviderConfig', location: `${baseUrl}/ServiceProviderConfig` },
  };
}

export function resourceTypes(baseUrl: string): Record<string, object> {
  return {
    User: {
      schemas: [RESOURCE_TYPE_SCHEMA],
      id: 'User',
      name: 'User',
      endpoint: '/Users',
      description: 'A person in the organization.',
      schema: USER_SCHEMA,
      meta: { resourceType: 'ResourceType', location: `${baseUrl}/ResourceTypes/User` },
    },
    Group: {
      schemas: [RESOURCE_TYPE_SCHEMA],
      id: 'Group',
      name: 'Group',
      endpoint: '/Groups',
      description: 'A group of people. The application decides what membership grants.',
      schema: GROUP_SCHEMA,
      meta: { resourceType: 'ResourceType', location: `${baseUrl}/ResourceTypes/Group` },
    },
  };
}

export function schemas(baseUrl: string): Record<string, object> {
  return {
    [USER_SCHEMA]: {
      schemas: [SCHEMA_SCHEMA],
      id: USER_SCHEMA,
      name: 'User',
      description: 'User account',
      attributes: USER_ATTRIBUTES,
      meta: { resourceType: 'Schema', location: `${baseUrl}/Schemas/${USER_SCHEMA}` },
    },
    [GROUP_SCHEMA]: {
      schemas: [SCHEMA_SCHEMA],
      id: GROUP_SCHEMA,
      name: 'Group',
      description: 'Group',
      attributes: GROUP_ATTRIBUTES,
      meta: { resourceType: 'Schema', location: `${baseUrl}/Schemas/${GROUP_SCHEMA}` },
    },
  };
}

export function listResponse(resources: object[], totalResults = resources.length, startIndex = 1): object {
  return {
    schemas: [LIST_RESPONSE],
    totalResults,
    startIndex,
    itemsPerPage: resources.length,
    Resources: resources,
  };
}
