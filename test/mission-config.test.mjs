// The payment API's decision on a Mission-bound token, held to the bank's own
// Mission configuration. Each cell calls decideMissionRequest directly, with
// the smallest configuration, token and Mission record it accepts.
//
// A configuration whose issuer or resource identifier is not a non-empty
// string is answered 503 RESOLUTION_UNAVAILABLE before the token is read,
// and a carried entry whose resource is not a non-empty string is no
// authority, whatever its resource_match.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RESOURCE_ACCESS, authorizeRequest, decideMissionRequest } from '../src/bank/mission.mjs';

const ISSUER = 'https://bank.example';
const RESOURCE = 'https://bank.example/v1/payments';
const MISSION_ID = 'mission-0001';
const NOW = new Date('2026-06-01T12:00:00Z');
const PAYMENT = { kind: 'payment', amountDecimal: '120.00', currency: 'USD' };
const REQUEST = { resource: RESOURCE, action: 'payments.create', amount: { amount: '120.00', currency: 'USD' } };

const UNAVAILABLE = { allowed: false, status: 503, category: 'RESOLUTION_UNAVAILABLE', challenge: null };
const NO_AUTHORITY = {
  allowed: false,
  status: 403,
  category: 'OUTSIDE_AUTHORITY',
  challenge: 'Bearer error="insufficient_scope", mission_denial="insufficient_authority"',
};
const outcome = ({ allowed, status, category, challenge }) => ({ allowed, status, category, challenge });

const entry = () => ({
  type: RESOURCE_ACCESS,
  resource: RESOURCE,
  actions: ['payments.create'],
  constraints: { max_amount: { amount: '200.00', currency: 'USD' } },
});

function missionConfig() {
  const record = { id: MISSION_ID, issuer: ISSUER, state: 'active', expires_at: '2026-06-01T13:00:00Z', authority_set: [entry()] };
  return { issuer: ISSUER, resource: RESOURCE, missions: new Map([[MISSION_ID, record]]) };
}

const missionToken = () => ({
  iss: ISSUER,
  aud: RESOURCE,
  jti: 'token-0001',
  mission: { id: MISSION_ID, issuer: ISSUER },
  authorization_details: [entry()],
});

// A value that is not a non-empty string, three ways.
const NOT_A_NAME = [
  { name: 'missing', value: undefined },
  { name: 'the empty string', value: '' },
  { name: 'a number', value: 7 },
];

const put = (object, key, value) => {
  if (value === undefined) delete object[key];
  else object[key] = value;
};

// A configuration whose issuer is the given value, and a token and a Mission
// record that name the same issuer wherever a string can.
function issuerCase(value) {
  const config = missionConfig();
  const token = missionToken();
  put(config, 'issuer', value);
  if (typeof value === 'string') {
    token.iss = value;
    token.mission.issuer = value;
    for (const record of config.missions.values()) record.issuer = value;
  }
  return { config, token };
}

// A configuration whose resource identifier is the given value, and a token
// whose audience and entries, and a Mission record whose entries, name the
// same value.
function resourceCase(value) {
  const config = missionConfig();
  const token = missionToken();
  put(config, 'resource', value);
  put(token, 'aud', value);
  for (const e of token.authorization_details) put(e, 'resource', value);
  for (const record of config.missions.values()) for (const e of record.authority_set) put(e, 'resource', value);
  return { config, token };
}

// decideMissionRequest on a token that records each member read from it,
// and each look at which members it has.
function decideWatched(token, config) {
  const reads = [];
  const watched = new Proxy(token, {
    get: (t, k, r) => (reads.push(k), Reflect.get(t, k, r)),
    has: (t, k) => (reads.push(k), Reflect.has(t, k)),
    ownKeys: (t) => (reads.push('(its member names)'), Reflect.ownKeys(t)),
    getOwnPropertyDescriptor: (t, k) => (reads.push(k), Reflect.getOwnPropertyDescriptor(t, k)),
  });
  return { result: decideMissionRequest(watched, PAYMENT, config, NOW), reads };
}

test('a Mission configuration whose issuer is not a non-empty string is refused, 503 RESOLUTION_UNAVAILABLE, with no challenge', () => {
  const whole = decideMissionRequest(missionToken(), PAYMENT, missionConfig(), NOW);
  assert.deepEqual(outcome(whole), { allowed: true, status: 200, category: null, challenge: undefined }, 'the whole configuration allows the payment');
  for (const { name, value } of NOT_A_NAME) {
    const { config, token } = issuerCase(value);
    const result = decideMissionRequest(token, PAYMENT, config, NOW);
    assert.deepEqual(outcome(result), UNAVAILABLE, `issuer ${name}: ${result.reason}`);
    assert.match(result.reason, /issuer/, `issuer ${name}`);
  }
});

test('a Mission configuration whose resource identifier is not a non-empty string is refused, 503 RESOLUTION_UNAVAILABLE, with no challenge', () => {
  for (const { name, value } of NOT_A_NAME) {
    const { config, token } = resourceCase(value);
    const result = decideMissionRequest(token, PAYMENT, config, NOW);
    assert.deepEqual(outcome(result), UNAVAILABLE, `resource ${name}: ${result.reason}`);
    assert.match(result.reason, /resource/, `resource ${name}`);
  }
});

test('a Mission configuration refused for its issuer or its resource identifier is refused before the token is read', () => {
  const whole = decideWatched(missionToken(), missionConfig());
  assert.equal(whole.result.allowed, true);
  assert.ok(whole.reads.includes('mission') && whole.reads.includes('authorization_details'), 'the watch sees the reads of a decision on the token');
  for (const [member, build] of [['issuer', issuerCase], ['resource', resourceCase]]) {
    for (const { name, value } of NOT_A_NAME) {
      const { config, token } = build(value);
      const { result, reads } = decideWatched(token, config);
      assert.deepEqual(outcome(result), UNAVAILABLE, `${member} ${name}: ${result.reason}`);
      assert.deepEqual(reads, [], `${member} ${name}: the token is not read`);
    }
  }
});

test('a carried entry whose resource is not a non-empty string is no authority, whatever its resource_match', () => {
  for (const match of [undefined, 'exact', 'prefix', 'pattern']) {
    for (const { name, value } of [...NOT_A_NAME, { name: 'null', value: null }]) {
      const token = missionToken();
      const [carried] = token.authorization_details;
      put(carried, 'resource', value);
      put(carried, 'resource_match', match);
      const said = `resource ${name}, resource_match ${match}`;

      const onEntries = authorizeRequest(token.authorization_details, REQUEST);
      assert.equal(onEntries.allowed, false, said);
      assert.equal(onEntries.category, 'OUTSIDE_AUTHORITY', said);
      assert.equal(onEntries.missionDenial, 'insufficient_authority', said);

      const result = decideMissionRequest(token, PAYMENT, missionConfig(), NOW);
      assert.deepEqual(outcome(result), NO_AUTHORITY, `${said}: ${result.reason}`);
    }
  }
  // An entry that names the resource under a matching mode the bank does not
  // implement is still one it cannot enforce, and it still allows nothing.
  const token = missionToken();
  token.authorization_details[0].resource_match = 'prefix';
  const result = decideMissionRequest(token, PAYMENT, missionConfig(), NOW);
  assert.deepEqual(outcome(result), {
    allowed: false,
    status: 403,
    category: 'UNENFORCEABLE',
    challenge: 'Bearer error="insufficient_scope", mission_denial="constraint_unrecognized"',
  }, result.reason);
});
