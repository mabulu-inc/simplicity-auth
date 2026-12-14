import { ScimError } from './errors.js';

/** One `attribute eq "value"` comparison, with the attribute name as the resource spells it. */
export interface EqClause {
  attribute: string;
  value: string;
}

// An attribute path, optionally with Entra's one value filter: emails[type eq "work"].value.
const CLAUSE = /^\s*([A-Za-z][\w.:-]*(?:\[\s*type\s+eq\s+"work"\s*\]\.value)?)\s+eq\s+("(?:[^"\\]|\\.)*")\s*$/i;

/**
 * Parse a SCIM filter: `eq` comparisons on string attributes, alone or joined
 * by `and`. That is every lookup Entra and Okta document. Anything else is
 * `400 invalidFilter`. Attribute names match in any casing (RFC 7643 §2.1) and
 * are returned as listed in `allowed`.
 */
export function parseFilter(filter: string, allowed: readonly string[]): EqClause[] {
  const parts = splitAnd(filter);
  return parts.map((part) => {
    const m = CLAUSE.exec(part);
    if (!m)
      throw new ScimError(
        400,
        `Unsupported filter: ${filter}. Only "attribute eq \\"value\\"", joined by "and", is supported.`,
        'invalidFilter',
      );
    const name = stripCoreUrn(m[1]!).replace(/\[\s*type\s+eq\s+"work"\s*\]/i, '[type eq "work"]');
    const attribute = allowed.find((a) => a.toLowerCase() === name.toLowerCase());
    if (!attribute) {
      throw new ScimError(
        400,
        `Filtering on ${m[1]} is not supported. Filter on ${allowed.join(' or ')}.`,
        'invalidFilter',
      );
    }
    let value: unknown;
    try {
      value = JSON.parse(m[2]!);
    } catch {
      throw new ScimError(400, `Malformed string in filter: ${m[2]}`, 'invalidFilter');
    }
    return { attribute, value: value as string };
  });
}

// Split on " and " outside quoted strings.
function splitAnd(filter: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let inString = false;
  for (let i = 0; i < filter.length; i++) {
    const c = filter[i];
    if (inString) {
      if (c === '\\') i++;
      else if (c === '"') inString = false;
    } else if (c === '"') {
      inString = true;
    } else if (/\s/.test(c!) && /^\s+and\s+/i.test(filter.slice(i))) {
      parts.push(filter.slice(start, i));
      const m = /^\s+and\s+/i.exec(filter.slice(i))!;
      i += m[0].length - 1;
      start = i + 1;
    }
  }
  parts.push(filter.slice(start));
  return parts;
}

const CORE_URNS = ['urn:ietf:params:scim:schemas:core:2.0:User:', 'urn:ietf:params:scim:schemas:core:2.0:Group:'];

/** Drop a core-schema URN prefix from an attribute path (RFC 7644 §3.10). */
export function stripCoreUrn(path: string): string {
  for (const urn of CORE_URNS) {
    if (path.toLowerCase().startsWith(urn.toLowerCase())) return path.slice(urn.length);
  }
  return path;
}
