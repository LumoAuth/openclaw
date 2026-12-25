import { createHash } from 'node:crypto';

/**
 * The digest of one exact call (`call_sha256`), as LumoAuth computes it
 * (contract/vectors/call-digest.json): lower-case hex SHA-256 of the UTF-8
 * bytes of the RFC 8785 (JSON Canonicalization Scheme) form of
 * `{"arguments": <arguments>, "name": <tool name>}`, with `{}` for absent
 * arguments.
 *
 * A LumoAuth approval is bound to this digest: the request carries it, and
 * the approval is redeemed with it before the tool runs.
 */

/** The arguments (or the name) have no RFC 8785 form, so the call cannot be bound to an approval. */
export class NoCanonicalForm extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NoCanonicalForm';
  }
}

/** LumoAuth's limit for `authorization_details.type` and for each action (characters). */
export const MAX_ACTION_NAME_CHARS = 128;

const MAX_DEPTH = 200;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/** A JSON object: its prototype is null or the `Object.prototype` of some realm. */
function isPlainObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value);
  return proto === null || Object.getPrototypeOf(proto) === null;
}

function typeName(value: unknown): string {
  if (value === null || typeof value !== 'object') return typeof value;
  const name = (value as { constructor?: { name?: unknown } }).constructor?.name;
  // The name goes into a message for the model: only a plain identifier is used.
  return typeof name === 'string' && /^[A-Za-z_$][A-Za-z0-9_$]{0,39}$/.test(name) ? name : 'object';
}

function text(value: string, what: string): string {
  if (LONE_SURROGATE.test(value)) throw new NoCanonicalForm(`${what} holds half of a surrogate pair`);
  // JSON.stringify escapes exactly what RFC 8785 §3.2.2.2 escapes (lone surrogates are refused above).
  return JSON.stringify(value);
}

function encode(value: unknown, depth: number, ancestors: Set<object>): string {
  if (depth > MAX_DEPTH) throw new NoCanonicalForm('the arguments are nested too deeply');
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'string') return text(value, 'a string');
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new NoCanonicalForm('a number that is not finite has no JSON form');
    // RFC 8785 §3.2.2.3: the ECMAScript Number-to-String form; negative zero is "0".
    return Object.is(value, -0) ? '0' : String(value);
  }
  if (typeof value !== 'object') throw new NoCanonicalForm(`a value of type ${typeName(value)} has no JSON form`);
  if (ancestors.has(value)) throw new NoCanonicalForm('the arguments contain a cycle');
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      const items: string[] = [];
      // An index loop: a hole in the array has no JSON form either.
      for (let i = 0; i < value.length; i += 1) items.push(encode(value[i], depth + 1, ancestors));
      return `[${items.join(',')}]`;
    }
    if (!isPlainObject(value)) throw new NoCanonicalForm(`a value of type ${typeName(value)} has no JSON form`);
    if (Object.getOwnPropertySymbols(value).length > 0) throw new NoCanonicalForm('an object key that is not a string');
    const record = value as Record<string, unknown>;
    const members: string[] = [];
    // Array.prototype.sort compares UTF-16 code units, as RFC 8785 §3.2.3 requires.
    for (const key of Object.keys(record).sort()) {
      const member = record[key];
      // A member without a value is absent in JSON.
      if (member === undefined) continue;
      members.push(`${text(key, 'an object key')}:${encode(member, depth + 1, ancestors)}`);
    }
    return `{${members.join(',')}}`;
  } finally {
    ancestors.delete(value);
  }
}

/** The RFC 8785 text of `{"arguments": A, "name": N}`. Throws `NoCanonicalForm`. */
export function callCanonical(name: unknown, args: unknown): string {
  if (typeof name !== 'string') throw new NoCanonicalForm('the tool name is not a string');
  const given = args === undefined || args === null ? {} : args;
  if (typeof given !== 'object' || Array.isArray(given) || !isPlainObject(given)) {
    throw new NoCanonicalForm('the arguments of a tool call must be a JSON object');
  }
  // "arguments" sorts before "name".
  return `{"arguments":${encode(given, 0, new Set())},"name":${text(name, 'the tool name')}}`;
}

/** `call_sha256` of one exact call. Throws `NoCanonicalForm`. */
export function callSha256(name: unknown, args: unknown): string {
  return createHash('sha256').update(callCanonical(name, args), 'utf8').digest('hex');
}

/** One call, held apart from the objects that the host and other plugins can reach. */
export interface BoundCall {
  /** The tool name, exactly as the host gave it. */
  readonly name: string;
  /** A private deep copy of the arguments. The approved call runs with this copy. */
  readonly arguments: Record<string, unknown>;
  readonly callSha256: string;
}

/**
 * Take the private copy of a call and its digest (SPEC §11.7).
 * Throws `NoCanonicalForm` when the call cannot be bound.
 */
export function bindCall(name: unknown, args: unknown): BoundCall {
  // The check runs on the given object first: a copy would turn some values
  // without a JSON form into plain data.
  callCanonical(name, args);
  let copy: Record<string, unknown>;
  try {
    copy = structuredClone((args ?? {}) as Record<string, unknown>);
  } catch {
    throw new NoCanonicalForm('the arguments cannot be copied');
  }
  return { name: name as string, arguments: copy, callSha256: callSha256(name, copy) };
}

/** Is the call, as it is now, the bound call? A call without a canonical form is not. */
export function isSameCall(bound: BoundCall, name: unknown, args: unknown): boolean {
  try {
    return callSha256(name, args) === bound.callSha256;
  } catch {
    return false;
  }
}

/** `authorization_details` of a LumoAuth approval request for a tool call (SPEC §11.7). */
export interface CallAuthorizationDetails {
  type: string;
  actions: string[];
  call_sha256: string;
}

/** A capability whose parts do not fit LumoAuth's limits. Nothing is cut to a length. */
export class ActionNameTooLong extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ActionNameTooLong';
  }
}

/**
 * `type` is the capability up to its last ":" and `actions` holds the last
 * segment: `mcp:gmail:external:send_email` gives `mcp:gmail:external` and
 * `["send_email"]`. A capability without ":" gives itself and no action.
 */
export function callAuthorizationDetails(capability: string, digest: string): CallAuthorizationDetails {
  const index = capability.lastIndexOf(':');
  const head = index === -1 ? '' : capability.slice(0, index);
  const tail = index === -1 ? capability : capability.slice(index + 1);
  const type = head || capability;
  const actions = head ? [tail] : [];
  for (const part of [type, ...actions]) {
    const length = [...part].length;
    if (length > MAX_ACTION_NAME_CHARS) {
      throw new ActionNameTooLong(`a part of the capability has ${length} characters, and LumoAuth takes at most ${MAX_ACTION_NAME_CHARS}`);
    }
  }
  return { type, actions, call_sha256: digest };
}
