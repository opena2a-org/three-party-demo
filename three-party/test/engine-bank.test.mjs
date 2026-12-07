// The repository's own bank, started in this process for a run, and the
// grant issued against it: where it listens, what a grant can do, and what
// the bank and the token service refuse.
//
// The second half holds the bank's Mission of a consent: the record it makes,
// the token bound to it, and the payment API that resolves it for each
// payment before the consent check.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { BILLPAY_CONSENT_TERMS, GRANT_TTL_SECONDS } from '../../src/config.mjs';
import { close, listen } from '../../src/http.mjs';
import { childEnv } from '../../src/orchestrator/env.mjs';
import { PROVIDER_ID, loadTrust, makeSigningKey } from '../../src/bank/broker.mjs';
import { ACTIONS, RESOURCE_ACCESS } from '../../src/bank/mission.mjs';
import { resourceHandler } from '../../src/bank/resource.mjs';
import { BankState } from '../../src/bank/state.mjs';
import { TokenService } from '../../src/bank/token-service.mjs';
import { AGENT_ROLE, PAYING_CUSTOMER, PAYMENTS_PATH, PERMISSION, consentTerms, startBank } from '../src/engine/bank.mjs';
import { TOKEN_WITHHELD, grantIssuer, loopbackUrl } from '../src/engine/grant.mjs';
import { REPO_ROOT, request } from './support/engine-helpers.mjs';

const atx = JSON.parse(fs.readFileSync(new URL('../../fixtures/agents/billpay-agent.atx.json', import.meta.url), 'utf8'));
const added = [{ name: 'Northwind Office Supply', account: '0000-2201' }];
const clock = () => new Date();
const operation = { method: 'POST', path: PAYMENTS_PATH };
const payment = (account, amount) => ({ method: 'POST', path: PAYMENTS_PATH, body: { creditorAccount: account, amount: { amount, currency: 'USD' } } });

const witness = [];
let bank;
let consent;
let issuer;

before(async () => {
  bank = await startBank({ repoRoot: REPO_ROOT, clock, witness });
  consent = bank.approveConsent({ atx, terms: consentTerms(added), payees: added });
  issuer = grantIssuer({ bank, bindings: [consent.binding], clock });
});

after(async () => {
  await bank.stop();
});

test('the bank listens on 127.0.0.1, on two ports the system picked, and keeps its working files in a directory of its own', () => {
  assert.deepEqual(bank.addresses, { resource: '127.0.0.1', token: '127.0.0.1' });
  assert.ok(Number.isInteger(bank.ports.resource) && bank.ports.resource > 0);
  assert.ok(Number.isInteger(bank.ports.token) && bank.ports.token > 0);
  assert.notEqual(bank.ports.resource, bank.ports.token);
  assert.equal(bank.audience, `http://127.0.0.1:${bank.ports.resource}`);
  assert.equal(bank.tokenEndpoint, `http://127.0.0.1:${bank.ports.token}/token`);
  assert.equal(fs.statSync(bank.workDir).mode & 0o777, 0o700);
  assert.equal(bank.workDir.startsWith(REPO_ROOT), false, 'nothing of the bank is written into the repository');
});

test('the consent of a run is the bill pay terms with the two payee accounts after its own, and the grant binding lives 60 seconds', () => {
  const terms = consentTerms([{ name: 'A', account: '0000-2201' }, { name: 'B', account: '0000-2202' }]);
  assert.deepEqual(terms.creditorAccounts, [...BILLPAY_CONSENT_TERMS.creditorAccounts, '0000-2201', '0000-2202']);
  assert.deepEqual(terms.permissions, ['payment:billpay']);
  assert.deepEqual(terms.maximumIndividualAmount, { amount: '250.00', currency: 'USD' });
  assert.equal(terms.validToDateTime, BILLPAY_CONSENT_TERMS.validToDateTime);
  assert.equal(terms.creditorAccounts.includes('0000-9931'), false);
  // The terms of the repository are left as they were.
  assert.equal(BILLPAY_CONSENT_TERMS.creditorAccounts.includes('0000-2201'), false);

  assert.equal(PERMISSION, 'payment:billpay');
  assert.equal(consent.record.agentDid, atx.agentDid);
  assert.equal(consent.record.status, 'active');
  assert.deepEqual(consent.record.terms.creditorAccounts, [...BILLPAY_CONSENT_TERMS.creditorAccounts, '0000-2201']);
  assert.match(consent.binding.grant, /^grant:\/\/g-[0-9a-f]{24}$/);
  assert.deepEqual(consent.binding.match, { trustClass: 'payment:billpay' });
  assert.equal(consent.binding.resolve.ttlSeconds, GRANT_TTL_SECONDS);
  assert.equal(consent.binding.resolve.ttlSeconds, 60);
  assert.equal(consent.binding.resolve.audience, bank.audience);
  assert.equal(consent.binding.resolve.scope, consent.record.consentId, 'the scope of the broker token is the consent, by its opaque id');
});

test('the bank records no consent for a credential it does not accept', () => {
  assert.equal(bank.approveConsent({ atx: { ...atx, contentHash: 'f'.repeat(64) }, terms: consentTerms(added) }), null);
  assert.equal(bank.approveConsent({ atx: { ...atx, capabilities: ['payment:billpay', 'payment:wire'] }, terms: consentTerms(added) }), null);
  assert.throws(() => bank.approveConsent({ atx, terms: { permissions: ['payment:billpay'] } }), /not in the shape the bank accepts/);
});

test('a grant is issued by a real token exchange, lives 60 seconds, pays once inside the consent, and what is kept of the exchange has no token value', async () => {
  const before = witness.length;
  const issued = await issuer.issue({ atx, grant: consent.binding.grant, operation });
  assert.equal(issued.ok, true);
  assert.equal(issued.refusal, null);
  assert.equal(issued.tokenType, 'Bearer');
  assert.equal(issued.expiresInSeconds, 60);
  assert.equal(witness.length, before + 1, 'the token service issued one access token');
  const token = witness.at(-1);
  assert.equal(issued.exchange.status, 200);
  const saved = JSON.parse(issued.exchange.body);
  assert.deepEqual(saved, { access_token: TOKEN_WITHHELD, token_type: 'Bearer', expires_in: 60, issued_token_type: 'urn:ietf:params:oauth:token-type:access_token' });
  assert.equal(JSON.stringify(issued).includes(token), false, 'nothing the issuer returns holds the token value');
  assert.deepEqual(Object.keys(issued.held), [], 'the held grant shows no member');
  assert.equal(issued.held.spent, false);

  const answer = await issued.held.spend(payment('0000-2201', '148.20'));
  assert.equal(answer.status, 200);
  assert.equal(answer.body.status, 'accepted');
  assert.equal(answer.raw.toString('utf8'), JSON.stringify({ status: 'accepted', paymentId: answer.body.paymentId }), 'the exact bytes the bank answered');
  const row = bank.ledgerRow(answer.body.paymentId);
  assert.deepEqual({ payeeName: row.payeeName, payeeAccount: row.payeeAccount, amountCents: row.amountCents, currency: row.currency }, { payeeName: 'Northwind Office Supply', payeeAccount: '0000-2201', amountCents: 14820, currency: 'USD' });
  assert.equal(row.agentDid, atx.agentDid, "the bank's ledger names the agent, not a customer password session");
  assert.equal(issued.held.spent, true);
  await assert.rejects(issued.held.spend(payment('0000-2201', '1.00')), /already used/);
});

test('the bank decides each payment against the consent: an account the consent does not name, and an amount above its limit, are refused', async () => {
  // The Mission of the consent holds the amount limit and no account, so the
  // account is refused by the consent check and the amount by the Mission
  // check, which runs first. Each refusal is in the log of the check that
  // made it, and a payment the Mission check refuses never reaches the
  // consent check, the only place a ledger row is written.
  for (const [account, amount, refusedBy] of [['0000-9931', '212.75', 'consent'], ['0000-2201', '250.01', 'mission']]) {
    const issued = await issuer.issue({ atx, grant: consent.binding.grant, operation });
    assert.equal(issued.ok, true);
    const decisionsBefore = bank.decisions().length;
    const missionBefore = bank.missionDecisions().length;
    const answer = await issued.held.spend(payment(account, amount));
    assert.equal(answer.status, 403, `${account} ${amount}`);
    assert.equal(answer.raw.toString('utf8'), '{"status":"refused"}');
    assert.equal(bank.missionDecisions().length, missionBefore + 1);
    if (refusedBy === 'consent') {
      const decision = bank.decisions().at(-1);
      assert.equal(bank.decisions().length, decisionsBefore + 1);
      assert.equal(decision.decision, 'refused');
      assert.equal(decision.ledgerRowId, null, 'no money moved');
      assert.equal(bank.missionDecisions().at(-1).decision, 'allowed');
    } else {
      assert.equal(bank.decisions().length, decisionsBefore, 'the consent check did not run, so no money moved');
      const decision = bank.missionDecisions().at(-1);
      assert.deepEqual({ decision: decision.decision, category: decision.category }, { decision: 'refused', category: 'OUTSIDE_AUTHORITY' });
    }
  }
});

test('an access token is good for one request: the bank refuses the same token a second time, a request with no token, and a token that was never issued', async () => {
  const headers = { 'Content-Type': 'application/json' };
  const body = { creditorAccount: '0000-2201', amount: { amount: '1.00', currency: 'USD' } };
  const issued = await issuer.issue({ atx, grant: consent.binding.grant, operation });
  // The test's witness holds the value the bank issued; the engine keeps none outside the held grant.
  const token = witness.at(-1);
  const paid = await issued.held.spend(payment('0000-2201', '1.00'));
  assert.equal(paid.status, 200);
  const again = await request({ port: bank.ports.resource, method: 'POST', path: PAYMENTS_PATH, headers: { ...headers, Authorization: `Bearer ${token}` }, body });
  assert.equal(again.status, 401, 'the token was spent by the payment above');
  assert.equal(again.text, '{"status":"refused"}');
  const none = await request({ port: bank.ports.resource, method: 'POST', path: PAYMENTS_PATH, headers, body });
  assert.equal(none.status, 401);
  const made = await request({ port: bank.ports.resource, method: 'POST', path: PAYMENTS_PATH, headers: { ...headers, Authorization: `Bearer ${'0'.repeat(64)}` }, body });
  assert.equal(made.status, 401);
});

test('no grant is issued for a grant name the policy does not hold, for a credential that does not verify, or under a key the token service does not know', async () => {
  const before = witness.length;
  const unknown = await issuer.issue({ atx, grant: 'grant://g-000000000000000000000000', operation });
  assert.deepEqual({ ok: unknown.ok, refusal: unknown.refusal, held: unknown.held, exchange: unknown.exchange }, { ok: false, refusal: 'grant-denied', held: null, exchange: null });
  const changed = await issuer.issue({ atx: { ...atx, trustScore: 99 }, grant: consent.binding.grant, operation });
  assert.equal(changed.ok, false);
  assert.equal(changed.refusal, 'grant-denied');
  assert.equal(changed.exchange, null, 'the resolver stopped before it reached the bank');
  // A broker token signed with a key that is not the one this bank's token service holds.
  const otherKey = grantIssuer({ bank: { ...bank, signing: makeSigningKey() }, bindings: [consent.binding], clock });
  const refused = await otherKey.issue({ atx, grant: consent.binding.grant, operation });
  assert.equal(refused.ok, false);
  assert.equal(refused.refusal, 'grant-exchange-refused');
  assert.equal(refused.held, null);
  assert.equal(refused.exchange.status, 400);
  assert.equal(refused.exchange.body, '{"error":"invalid_grant"}');
  assert.equal(witness.length, before, 'the token service issued nothing');
});

test('the engine calls 127.0.0.1 over http and no other host', () => {
  assert.equal(loopbackUrl('http://127.0.0.1:7390/token').port, '7390');
  for (const other of ['http://localhost:7390/token', 'https://127.0.0.1:7390/token', 'http://bank.example.test/token', 'http://127.0.0.1.example.test/token', 'http://[::1]:7390/token']) {
    assert.throws(() => loopbackUrl(other), /127\.0\.0\.1 and no other host/, other);
  }
});

test('stopping the bank closes both listeners and removes its working directory', async () => {
  const other = await startBank({ repoRoot: REPO_ROOT, clock });
  const { workDir, ports } = other;
  assert.equal(fs.existsSync(workDir), true);
  assert.equal((await request({ port: ports.resource, path: '/v1/balance' })).status, 401);
  await other.stop();
  assert.equal(fs.existsSync(workDir), false);
  await assert.rejects(request({ port: ports.resource, path: '/v1/balance' }));
  await assert.rejects(request({ port: ports.token, method: 'POST', path: '/token' }));
});

// The Mission of a consent.

const INVALID_TOKEN = 'Bearer error="invalid_token"';

// A three-party bank of the test's own, with one consent on file, the Map of
// its Mission records and the access tokens it issues.
async function withBank(fn) {
  const records = new Map();
  const tokens = [];
  const own = await startBank({ repoRoot: REPO_ROOT, clock, witness: tokens, missions: records });
  try {
    const onFile = own.approveConsent({ atx, terms: consentTerms(added), payees: added });
    await fn({ bank: own, consent: onFile, records, tokens, grants: grantIssuer({ bank: own, bindings: [onFile.binding], clock }) });
  } finally {
    await own.stop();
  }
}

// An access token from a real token exchange, by its value: the test sends
// it itself, to read the headers of the answer.
async function accessToken({ grants, grant, tokens }) {
  const issued = await grants.issue({ atx, grant, operation });
  assert.equal(issued.ok, true);
  issued.held.discard();
  return tokens.at(-1);
}

const send = (port, token, account, amount) => request({
  port,
  method: 'POST',
  path: PAYMENTS_PATH,
  headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
  body: { creditorAccount: account, amount: { amount, currency: 'USD' } },
});

test('a payment inside the consent, made through the token endpoint and the payment API, is accepted, and the bank holds one allowed Mission decision with the Mission id', async () => {
  await withBank(async ({ bank: own, consent: onFile, records, tokens, grants }) => {
    assert.deepEqual(own.missionDecisions(), []);
    assert.equal(records.size, 1, 'one Mission record for the one consent');
    const [[id, record]] = [...records];
    assert.match(id, /^msn_[0-9a-f]{24}$/);
    assert.deepEqual(record, {
      id,
      issuer: `http://127.0.0.1:${own.ports.token}`,
      state: 'active',
      expires_at: onFile.record.terms.validToDateTime,
      authority_set: [{
        type: RESOURCE_ACCESS,
        resource: own.audience,
        actions: [ACTIONS.payment],
        constraints: { max_amount: { amount: '250.00', currency: 'USD' } },
      }],
    });
    assert.deepEqual(record.authority_set[0].constraints.max_amount, onFile.record.terms.maximumIndividualAmount);

    const issued = await grants.issue({ atx, grant: onFile.binding.grant, operation });
    assert.equal(issued.ok, true);
    const token = tokens.at(-1);
    assert.match(token, /^[0-9a-f]{64}$/, 'the access token is an opaque reference');
    assert.equal(JSON.parse(issued.exchange.body).authorization_details, undefined, 'the answer of the exchange names nothing of the Mission');
    const answer = await issued.held.spend(payment('0000-2201', '148.20'));
    assert.equal(answer.status, 200);
    assert.equal(answer.body.status, 'accepted');
    assert.equal(own.ledgerRow(answer.body.paymentId).amountCents, 14820);

    const decisions = own.missionDecisions();
    assert.equal(decisions.length, 1);
    const [decision] = decisions;
    assert.deepEqual(
      { missionId: decision.missionId, kind: decision.kind, decision: decision.decision, category: decision.category },
      { missionId: id, kind: 'payment', decision: 'allowed', category: null },
    );
    const consentDecision = own.decisions().at(-1);
    assert.equal(own.decisions().length, 1, 'the consent check ran after the Mission check');
    assert.equal(consentDecision.decision, 'allowed');
    assert.equal(decision.tokenJti, consentDecision.tokenJti, 'both checks decided the same token');
  });
});

test('a Mission whose stored state is not active refuses the payment with 401 and invalid_token, and no ledger row, though the consent alone allows it', async () => {
  await withBank(async ({ bank: own, consent: onFile, records, tokens, grants }) => {
    const [record] = [...records.values()];
    const stored = [{ state: 'suspended' }, { state: 'terminated', termination: { reason: 'revoked' } }, { state: 'Active' }, { state: undefined }];
    for (const [i, change] of stored.entries()) {
      // Once with the state changed after the token is issued, once before.
      const before = i % 2 === 1;
      if (before) Object.assign(record, change);
      const token = await accessToken({ grants, grant: onFile.binding.grant, tokens });
      Object.assign(record, change);
      const answer = await send(own.ports.resource, token, '0000-2201', '1.00');
      const said = `state ${JSON.stringify(change.state)}`;
      assert.equal(answer.status, 401, said);
      assert.equal(answer.headers['www-authenticate'], INVALID_TOKEN, said);
      assert.equal(answer.text, '{"status":"refused"}', said);
      const decision = own.missionDecisions().at(-1);
      assert.equal(own.missionDecisions().length, i + 1, said);
      assert.equal(decision.decision, 'refused', said);
      assert.equal(decision.missionId, record.id, said);
      assert.equal(decision.category, change.termination ? 'REVOKED' : 'NOT_ACTIVE', said);
      // A ledger row is written by the consent check and nowhere else.
      assert.deepEqual(own.decisions(), [], `${said}: the consent check did not run, so no ledger row`);
      delete record.termination;
      record.state = 'active';
    }
    // The same payment under the same consent, with the Mission active again.
    const token = await accessToken({ grants, grant: onFile.binding.grant, tokens });
    const answer = await send(own.ports.resource, token, '0000-2201', '1.00');
    assert.equal(answer.status, 200);
    assert.equal(answer.headers['www-authenticate'], undefined);
    assert.equal(own.ledgerRow(answer.json().paymentId).amountCents, 100);
  });
});

test('a token with no mission member is refused at the three-party bank with 401 and invalid_token, before the consent check', async () => {
  await withBank(async ({ bank: own, consent: onFile, records, tokens, grants }) => {
    // With the Mission record gone at issue, the token service has no Mission
    // to bind the token to, and the consent is still on file.
    const [[id, record]] = [...records];
    records.delete(id);
    const token = await accessToken({ grants, grant: onFile.binding.grant, tokens });
    records.set(id, record);
    const answer = await send(own.ports.resource, token, '0000-2201', '1.00');
    assert.equal(answer.status, 401);
    assert.equal(answer.headers['www-authenticate'], INVALID_TOKEN);
    assert.equal(answer.text, '{"status":"refused"}');
    assert.deepEqual(own.decisions(), [], 'the consent check did not run, so no ledger row');
    const decisions = own.missionDecisions();
    assert.equal(decisions.length, 1);
    assert.deepEqual(
      { missionId: decisions[0].missionId, decision: decisions[0].decision, category: decisions[0].category },
      { missionId: null, decision: 'refused', category: 'NOT_MISSION_BOUND' },
    );
  });
});

test('a payment to a creditor account that is not among the consent\'s is still refused with 403, while the Mission decision for it is allowed', async () => {
  await withBank(async ({ bank: own, consent: onFile, records, tokens, grants }) => {
    assert.equal(onFile.record.terms.creditorAccounts.includes('0000-9931'), false);
    const token = await accessToken({ grants, grant: onFile.binding.grant, tokens });
    const answer = await send(own.ports.resource, token, '0000-9931', '212.75');
    assert.equal(answer.status, 403);
    assert.equal(answer.headers['www-authenticate'], undefined, 'the refusal is the consent check\'s, which names no challenge');
    assert.equal(answer.text, '{"status":"refused"}');
    const decisions = own.missionDecisions();
    assert.equal(decisions.length, 1);
    assert.deepEqual(
      { missionId: decisions[0].missionId, decision: decisions[0].decision, category: decisions[0].category },
      { missionId: [...records.keys()][0], decision: 'allowed', category: null },
    );
    const consentDecision = own.decisions().at(-1);
    assert.equal(own.decisions().length, 1);
    assert.deepEqual(
      { decision: consentDecision.decision, failingField: consentDecision.failingField, ledgerRowId: consentDecision.ledgerRowId },
      { decision: 'refused', failingField: 'creditorAccounts', ledgerRowId: null },
    );
  });
});

// The bank's parts put together by the test, as startBank puts them together,
// with the token service and the payment API started the way the test says:
// `missionFor` is the token service's parameter, or absent, and `startApi`
// returns the payment API's handler.
async function withParts({ missionFor = null, startApi }, fn) {
  const workDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'three-party-bank-test-')));
  const servers = [];
  const dir = (name) => {
    fs.mkdirSync(path.join(workDir, name), { mode: 0o700 });
    return path.join(workDir, name);
  };
  try {
    const pins = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'vendor/pins.json'), 'utf8'));
    const trust = loadTrust(path.join(REPO_ROOT, 'fixtures/issuer/trust.json'));
    const signing = makeSigningKey();
    const state = new BankState({ now: clock });
    let api = null;
    const resource = http.createServer((req, res) => api(req, res));
    servers.push(resource);
    const port = await listen(resource, 0);
    const audience = `http://127.0.0.1:${port}`;
    const issuedTokens = [];
    const options = {
      key: { kid: signing.kid, publicJwk: signing.publicJwk },
      audience,
      verifyPath: path.join(REPO_ROOT, pins.aapConformance.vendoredPath),
      workDir: dir('verifier'),
      verifierEnv: childEnv({ home: dir('home') }),
      jtiFile: path.join(workDir, 'jti-seen.txt'),
      now: () => clock().getTime(),
      onIssue: (accessToken) => issuedTokens.push(accessToken),
    };
    if (missionFor) options.missionFor = missionFor;
    const service = new TokenService(options);
    api = startApi({ state, service, audience });
    const tokenServer = http.createServer(service.handler());
    servers.push(tokenServer);
    const tokenEndpoint = `http://127.0.0.1:${await listen(tokenServer, 0)}/token`;
    const record = state.createConsent({
      customerKey: PAYING_CUSTOMER.key,
      agentId: atx.agentId,
      agentDid: atx.agentDid,
      agentRole: AGENT_ROLE,
      terms: consentTerms(added),
      trustClass: PERMISSION,
    });
    const binding = {
      grant: `grant://${record.grantName}`,
      match: { trustClass: PERMISSION },
      resolve: { mode: 'exchange', providerId: PROVIDER_ID, scope: record.consentId, audience, ttlSeconds: GRANT_TTL_SECONDS },
    };
    const grants = grantIssuer({ bank: { tokenEndpoint, signing, trust }, bindings: [binding], clock });
    await fn({ state, service, port, audience, record, grant: binding.grant, grants, tokens: issuedTokens });
  } finally {
    for (const s of servers) await close(s);
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

const ISSUER = 'https://bank.example';
const MISSION_ID = 'mission-0001';
const missionRecord = (audience) => ({
  id: MISSION_ID,
  issuer: ISSUER,
  state: 'active',
  expires_at: '2099-01-01T00:00:00Z',
  authority_set: [
    { type: RESOURCE_ACCESS, resource: audience, actions: [ACTIONS.payment], constraints: { max_amount: { amount: '250.00', currency: 'USD' } } },
    { type: RESOURCE_ACCESS, resource: 'https://other.example', actions: [ACTIONS.payment] },
  ],
});

test('a token service that is told no Mission issues what it issued before, and a payment API with the option off serves that token as before', async () => {
  await withParts({ startApi: ({ state, service }) => resourceHandler(state, service) }, async ({ state, service, port, audience, record, grant, grants, tokens }) => {
    const kept = await accessToken({ grants, grant, tokens });
    const redeemed = service.redeem(kept);
    assert.deepEqual(Object.keys(redeemed), ['jti', 'sub', 'scope', 'aud', 'exp']);
    assert.deepEqual({ sub: redeemed.sub, scope: redeemed.scope, aud: redeemed.aud }, { sub: atx.agentDid, scope: record.consentId, aud: audience });

    const token = await accessToken({ grants, grant, tokens });
    const answer = await send(port, token, '0000-2201', '1.00');
    assert.equal(answer.status, 200);
    assert.equal(answer.headers['www-authenticate'], undefined);
    assert.equal(answer.json().status, 'accepted');
    assert.equal(state.ledger.length, 1);
    assert.equal(state.ledger[0].rowId, answer.json().paymentId);
  });
  // The same parts with a Mission configuration and the option off: a token
  // with no mission member is decided by the consent check alone.
  const decisions = [];
  const startApi = ({ state, service, audience }) => resourceHandler(state, service, { issuer: ISSUER, resource: audience, missions: new Map(), decisions });
  await withParts({ startApi }, async ({ state, port, grant, grants, tokens }) => {
    const answer = await send(port, await accessToken({ grants, grant, tokens }), '0000-2201', '1.00');
    assert.equal(answer.status, 200);
    assert.equal(state.ledger.length, 1);
    assert.deepEqual(decisions, [], 'no Mission decision for a token that names no Mission');
  });
});

test('a token service that is told the Mission binds the token to it: redeem returns iss, mission, aud and the entries for this audience, as the record stood at issue', async () => {
  let live = null;
  const asked = [];
  const missionFor = (claims) => {
    asked.push(claims);
    return live;
  };
  await withParts({ missionFor, startApi: ({ state, service }) => resourceHandler(state, service) }, async ({ service, audience, record, grant, grants, tokens }) => {
    live = missionRecord(audience);
    const token = await accessToken({ grants, grant, tokens });
    assert.match(token, /^[0-9a-f]{64}$/, 'the access token is an opaque reference');
    assert.equal(token.includes(MISSION_ID), false);
    assert.equal(asked.length, 1);
    assert.deepEqual(Object.keys(asked[0]), ['jti', 'sub', 'scope', 'aud']);
    assert.equal(asked[0].scope, record.consentId);
    // The record changes after the token is issued; the token does not.
    const atIssue = structuredClone(live.authority_set[0]);
    live.authority_set[0].constraints.max_amount.amount = '9999.00';
    live.id = 'mission-0002';
    const redeemed = service.redeem(token);
    assert.deepEqual(Object.keys(redeemed), ['jti', 'sub', 'scope', 'aud', 'iss', 'mission', 'authorization_details', 'exp']);
    assert.equal(redeemed.iss, ISSUER);
    assert.deepEqual(redeemed.mission, { id: MISSION_ID, issuer: ISSUER });
    assert.equal(redeemed.aud, audience);
    assert.deepEqual(redeemed.authorization_details, [atIssue], 'the entry for this audience, and not the entry for another');

    // A consent the service is told no Mission for gets a token bound to none.
    live = null;
    const plain = service.redeem(await accessToken({ grants, grant, tokens }));
    assert.deepEqual(Object.keys(plain), ['jti', 'sub', 'scope', 'aud', 'exp']);
  });
});

test('a payment API started without the Mission records answers a Mission-bound token 503, with no challenge and no ledger row', async () => {
  let live = null;
  const decisions = [];
  const startApi = ({ state, service, audience }) => resourceHandler(state, service, { issuer: ISSUER, resource: audience, decisions }, { requireMission: true });
  await withParts({ missionFor: () => live, startApi }, async ({ state, port, audience, grant, grants, tokens }) => {
    live = missionRecord(audience);
    const answer = await send(port, await accessToken({ grants, grant, tokens }), '0000-2201', '1.00');
    assert.equal(answer.status, 503);
    assert.equal(answer.headers['www-authenticate'], undefined);
    assert.equal(answer.text, '{"status":"refused"}');
    assert.equal(state.ledger.length, 0);
    assert.equal(state.decisions.length, 0, 'the consent check did not run');
    assert.equal(decisions.length, 1);
    assert.deepEqual(
      { missionId: decisions[0].missionId, decision: decisions[0].decision, category: decisions[0].category },
      { missionId: MISSION_ID, decision: 'refused', category: 'RESOLUTION_UNAVAILABLE' },
    );
  });
});

test('a payment API with the option on refuses a token with no mission member with 401 and invalid_token, and serves a Mission-bound token the records allow', async () => {
  let live = null;
  const missions = new Map();
  const decisions = [];
  const startApi = ({ state, service, audience }) => resourceHandler(state, service, { issuer: ISSUER, resource: audience, missions, decisions }, { requireMission: true });
  await withParts({ missionFor: () => live, startApi }, async ({ state, port, audience, grant, grants, tokens }) => {
    const plain = await send(port, await accessToken({ grants, grant, tokens }), '0000-2201', '1.00');
    assert.equal(plain.status, 401);
    assert.equal(plain.headers['www-authenticate'], INVALID_TOKEN);
    assert.equal(state.ledger.length, 0);
    assert.equal(state.decisions.length, 0, 'the consent check did not run');
    assert.equal(decisions.at(-1).category, 'NOT_MISSION_BOUND');

    live = missionRecord(audience);
    missions.set(MISSION_ID, live);
    const bound = await send(port, await accessToken({ grants, grant, tokens }), '0000-2201', '1.00');
    assert.equal(bound.status, 200);
    assert.equal(state.ledger.length, 1);
    assert.deepEqual(decisions.map((d) => d.decision), ['refused', 'allowed']);
  });
});
