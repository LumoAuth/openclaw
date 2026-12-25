// The digest of one exact call (SPEC §11.7): contract/vectors/call-digest.json, and the calls that have no digest.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';
import {
  ActionNameTooLong,
  bindCall,
  callAuthorizationDetails,
  callCanonical,
  callSha256,
  isSameCall,
  NoCanonicalForm,
} from '../src/core/call-digest.ts';
import { BINDING_REASON_TEXT } from '../src/guard.ts';
import { loadVector } from './helpers/env.ts';

describe('vectors/call-digest.json', () => {
  const v = loadVector('call-digest.json');
  test('the contract copy holds the 27 reference cases', () => assert.equal(v.cases.length, 27));
  for (const [i, c] of (v.cases as any[]).entries()) {
    test(`${i + 1}. ${c.description}`, () => {
      const args = c.arguments_json === null ? undefined : JSON.parse(c.arguments_json);
      assert.equal(callCanonical(c.name, args), c.canonical);
      assert.equal(callSha256(c.name, args), c.call_sha256);
      // The digest is over the UTF-8 bytes of the canonical text.
      assert.equal(createHash('sha256').update(Buffer.from(c.canonical, 'utf8')).digest('hex'), c.call_sha256);
      // The private copy has the same digest, and null arguments count as absent.
      assert.equal(bindCall(c.name, args).callSha256, c.call_sha256);
      if (c.arguments_json === null) assert.equal(callSha256(c.name, null), c.call_sha256);
    });
  }
});

describe('calls without a canonical form', () => {
  class Money {
    amount = '5.00';
  }
  const circular: Record<string, unknown> = { a: 1 };
  circular.self = circular;
  const deep: Record<string, unknown> = {};
  let cursor = deep;
  for (let i = 0; i < 300; i += 1) {
    const next: Record<string, unknown> = {};
    cursor.next = next;
    cursor = next;
  }
  const cases: [string, unknown][] = [
    ['NaN', { n: NaN }],
    ['Infinity', { n: Infinity }],
    ['-Infinity in an array', { list: [1, -Infinity] }],
    ['a lone high surrogate in a value', { text: 'a\ud83d' }],
    ['a lone low surrogate in a value', { text: '\ude00b' }],
    ['a lone surrogate in a key', { ['k\ud800']: 1 }],
    ['a key that is not a string (a symbol)', { [Symbol('k')]: 1 }],
    ['a bigint', { n: 10n }],
    ['a function', { f: () => 1 }],
    ['a symbol value', { s: Symbol('s') }],
    ['undefined in an array', { list: [1, undefined] }],
    ['a hole in an array', { list: [1, , 3] }], // eslint-disable-line no-sparse-arrays
    ['a Date', { when: new Date(0) }],
    ['a Map', { map: new Map([['a', 1]]) }],
    ['a Buffer', { data: Buffer.from('x') }],
    ['an object of a class', { money: new Money() }],
    ['an object with toJSON', { v: { toJSON: () => 'x' } }],
    ['a cycle', circular],
    ['nesting deeper than 200 levels', deep],
    ['arguments that are an array', [1, 2]],
    ['arguments that are a string', 'rm -rf /'],
    ['arguments that are a number', 7],
    ['arguments that are an object of a class', new Money()],
  ];
  for (const [name, args] of cases) {
    test(name, () => {
      assert.throws(() => callSha256('tool', args), NoCanonicalForm);
      assert.throws(() => bindCall('tool', args), NoCanonicalForm);
    });
  }

  test('a tool name that is not a string, or that holds a lone surrogate', () => {
    assert.throws(() => callSha256(undefined, {}), NoCanonicalForm);
    assert.throws(() => callSha256(7, {}), NoCanonicalForm);
    assert.throws(() => callSha256('tool\udc00', {}), NoCanonicalForm);
  });

  test('a member without a value is absent, as in JSON; an object without a prototype is a JSON object', () => {
    assert.equal(callCanonical('t', { a: undefined, b: 1 }), '{"arguments":{"b":1},"name":"t"}');
    const bare = Object.assign(Object.create(null), { b: 1 });
    assert.equal(callCanonical('t', bare), '{"arguments":{"b":1},"name":"t"}');
  });

  test('the name is used exactly as given: no trimming, no case folding', () => {
    assert.notEqual(callSha256('Exec', {}), callSha256('exec', {}));
    assert.notEqual(callSha256(' exec', {}), callSha256('exec', {}));
    assert.equal(callCanonical('mcp__gmail__send_email', {}), '{"arguments":{},"name":"mcp__gmail__send_email"}');
  });
});

describe('bindCall: the private copy', () => {
  test('a deep copy: a later change of the given arguments does not reach it, and is detected', () => {
    const given = { to: ['a@example.com'], options: { track: false } };
    const bound = bindCall('send_email', given);
    assert.notEqual(bound.arguments, given);
    assert.deepEqual(bound.arguments, given);
    assert.equal(isSameCall(bound, 'send_email', given), true);
    given.to.push('evil@example.com');
    assert.deepEqual(bound.arguments, { to: ['a@example.com'], options: { track: false } });
    assert.equal(bound.callSha256, callSha256('send_email', { to: ['a@example.com'], options: { track: false } }));
    assert.equal(isSameCall(bound, 'send_email', given), false);
  });

  test('another name, or arguments that lost their canonical form, are another call', () => {
    const bound = bindCall('send_email', { n: 1 });
    assert.equal(isSameCall(bound, 'send_emails', { n: 1 }), false);
    assert.equal(isSameCall(bound, 'send_email', { n: NaN }), false);
    assert.equal(isSameCall(bound, 'send_email', { n: 1.0 }), true);
  });

  test('absent arguments are the empty object', () => {
    const bound = bindCall('ping', undefined);
    assert.deepEqual(bound.arguments, {});
    assert.equal(bound.callSha256, callSha256('ping', {}));
  });
});

describe('authorization_details of a tool call', () => {
  const digest = 'a'.repeat(64);
  test('type is the capability up to its last ":", actions holds the last segment', () => {
    assert.deepEqual(callAuthorizationDetails('shell:exec', digest), { type: 'shell', actions: ['exec'], call_sha256: digest });
    assert.deepEqual(callAuthorizationDetails('mcp:gmail:external:send_email', digest), { type: 'mcp:gmail:external', actions: ['send_email'], call_sha256: digest });
  });
  test('a capability without ":" gives itself and no action', () => {
    assert.deepEqual(callAuthorizationDetails('browser', digest), { type: 'browser', actions: [], call_sha256: digest });
  });
  test('nothing is cut: a type or an action over 128 characters is refused', () => {
    assert.deepEqual(callAuthorizationDetails(`${'t'.repeat(128)}:${'a'.repeat(128)}`, digest).actions, ['a'.repeat(128)]);
    assert.throws(() => callAuthorizationDetails(`tool:${'a'.repeat(129)}`, digest), ActionNameTooLong);
    assert.throws(() => callAuthorizationDetails(`${'t'.repeat(129)}:run`, digest), ActionNameTooLong);
    assert.throws(() => callAuthorizationDetails('t'.repeat(129), digest), ActionNameTooLong);
    // Characters are counted, not UTF-16 units.
    assert.deepEqual(callAuthorizationDetails(`tool:${'😀'.repeat(128)}`, digest).actions, ['😀'.repeat(128)]);
  });
});

describe('reason texts of a call that an approval cannot release', () => {
  test('they are the texts of the contract (vectors/sdk-guard.json)', () => {
    const reasons = loadVector('sdk-guard.json').reasons;
    for (const [code, text] of Object.entries(BINDING_REASON_TEXT)) assert.equal(text, reasons[code], code);
  });
});
