'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { createNonce } = require('../lib/credentials.js');
const { Revocations } = require('../lib/revocations.js');
const helpers = require('./turn-helpers.js');

const { loadIce, turnOptions, clientAuth, packet, TRANSPORT } = helpers;
const { expectCode, openUdp } = helpers;

const REMOTE = { address: '127.0.0.1', port: 50000, family: 'IPv4' };
const DAY = 24 * 60 * 60;
// The start of a second, so that a credential of this moment is of its second
const NOW = Math.floor(Date.now() / 1000) * 1000;

const fixture = (t, options = turnOptions()) => {
  const { ice } = loadIce(options);
  t.after(() => ice.close());
  const packets = [];
  const socket = {
    address: () => ({ address: '0.0.0.0', port: 3478 }),
    send: (buffer) => packets.push(buffer),
  };
  const refresh = async (identity, options = {}) => {
    const buffer = packet('refresh', [], identity, options);
    await ice.receiveDatagram(socket, buffer, REMOTE);
    return packets.at(-1);
  };
  const issue = (peer, now, port = REMOTE.port) => {
    const issuer = { options: { ...ice.options, now } };
    return clientAuth(issuer, peer, port);
  };
  return { ice, refresh, issue };
};

test('a revocation covers what was issued up to its second', async (t) => {
  const { ice, refresh, issue } = fixture(t);
  const revoked = [NOW - 60000, NOW, NOW + 999];
  const later = issue('ada', NOW + 1000);
  const other = issue('ada-2', NOW);
  for (const now of revoked) {
    const identity = issue('ada', now);
    expectCode(await refresh(identity), 437, identity.key);
  }
  ice.revoke([{ peer: 'ada', time: NOW }]);
  for (const now of revoked) expectCode(await refresh(issue('ada', now)), 401);
  expectCode(await refresh(later), 437, later.key);
  expectCode(await refresh(other), 437, other.key);
});

test('a longer lifetime never evades a revocation', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: NOW });
  const { ice, refresh, issue } = fixture(t, {
    ...turnOptions(),
    credentialTtl: 3600,
  });
  const options = { ...ice.options, now: NOW, credentialTtl: 7200 };
  const old = () => clientAuth({ options }, 'ada', REMOTE.port);
  ice.revoke([{ peer: 'ada', time: NOW }]);
  expectCode(await refresh(old()), 401);
  const later = issue('ada', NOW + 1000);
  expectCode(await refresh(later), 437, later.key);
  t.mock.timers.tick(3600000);
  ice.sweep();
  assert.equal(ice.revocations.expiries.size, 0);
  expectCode(await refresh(old()), 401);
});

test('revocation compares issue times even with equal deadlines', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: NOW });
  const { ice, refresh } = fixture(t, {
    ...turnOptions(),
    credentialTtl: 7200,
  });
  const options = { ...ice.options, now: NOW };
  const first = clientAuth({ options }, 'ada', REMOTE.port);
  t.mock.timers.tick(1800000);
  ice.revoke([{ peer: 'ada', time: Date.now() }]);
  t.mock.timers.tick(1800000);
  const shorter = { ...options, now: Date.now(), credentialTtl: 3600 };
  const next = clientAuth({ options: shorter }, 'ada', REMOTE.port);
  const old = { ...first, nonce: next.nonce };
  expectCode(await refresh(old), 401);
  expectCode(await refresh(next), 437, next.key);
  expectCode(await refresh({ ...next, key: old.key }), 401);
});

test('an older revocation does not replace a later one', async (t) => {
  const { ice, refresh, issue } = fixture(t);
  const identity = issue('ada', NOW);
  ice.revoke([
    { peer: 'ada', time: NOW },
    { peer: 'ada', time: NOW - 5000 },
  ]);
  ice.revoke([{ peer: 'ada', time: NOW - 1000 }]);
  expectCode(await refresh(identity), 401);
});

test('the reply does not tell that a peer is revoked', async (t) => {
  // Nonces hold the second, so equal replies need one clock
  t.mock.timers.enable({ apis: ['Date'], now: NOW });
  const { ice, refresh, issue } = fixture(t);
  const revoked = issue('ada', NOW);
  const unknown = issue('bob', NOW);
  const expired = issue('bob', NOW - 2 * DAY * 1000);
  const key = crypto.randomBytes(16);
  const transactionId = crypto.randomBytes(12);
  const ask = (identity) => refresh(identity, { transactionId });
  const wrong = await ask({ ...revoked, key });
  expectCode(wrong, 401);
  ice.revoke([{ peer: 'ada', time: NOW }]);
  const refused = [revoked, { ...revoked, key }, { ...unknown, key }, expired];
  for (const identity of refused) {
    assert.deepEqual(await ask(identity), wrong);
  }
});

test('revocations are looked up only for a right password', async (t) => {
  const { ice, refresh, issue } = fixture(t);
  ice.revoke([{ peer: 'ada', time: NOW }]);
  const { mock } = t.mock.method(ice.revocations, 'has');
  const key = crypto.randomBytes(16);
  for (const peer of ['ada', 'bob']) {
    const identity = issue(peer, NOW);
    expectCode(await refresh({ ...identity, key }), 401);
    assert.equal(mock.callCount(), 0);
    await refresh(identity);
    assert.equal(mock.callCount(), 1);
    mock.resetCalls();
  }
});

test('a stale nonce does not hide that a credential is revoked', async (t) => {
  const { ice, refresh, issue } = fixture(t);
  const nonce = createNonce(ice.options.secret, REMOTE, NOW - 601000);
  const identity = { ...issue('ada', NOW), nonce };
  expectCode(await refresh(identity), 438, identity.key);
  ice.revoke([{ peer: 'ada', time: NOW }]);
  expectCode(await refresh(identity), 401);
});

test('a revocation is forgotten with the last credential', async (t) => {
  const credentialTtl = 3600;
  const { ice } = fixture(t, { ...turnOptions(), credentialTtl });
  const { expiries } = ice.revocations;
  ice.revoke([
    { peer: 'ada', time: NOW - 60000 },
    { peer: 'bob', time: NOW },
  ]);
  const end = NOW + credentialTtl * 1000;
  ice.sweep(end - 60001);
  assert.deepEqual([...expiries.keys()], ['ada', 'bob']);
  ice.sweep(end - 60000);
  assert.deepEqual([...expiries.keys()], ['bob']);
  ice.sweep(end - 1);
  assert.equal(expiries.size, 1);
  ice.sweep(end);
  assert.equal(expiries.size, 0);
});

test('a sweep expires older revocations behind newer ones', () => {
  const revocations = new Revocations(DAY);
  const end = NOW + DAY * 1000;
  revocations.add([
    { peer: 'ada', time: NOW },
    { peer: 'bob', time: NOW - 2000 },
    { peer: 'eve', time: NOW - 1000 },
  ]);
  revocations.sweep(end - 2000);
  assert.deepEqual([...revocations.expiries.keys()], ['ada', 'eve']);
  revocations.sweep(end - 1000);
  assert.deepEqual([...revocations.expiries.keys()], ['ada']);
  revocations.sweep(end);
  assert.equal(revocations.expiries.size, 0);
});

test('revocations are kept in the order of arrival', () => {
  const revocations = new Revocations(DAY);
  const { expiries } = revocations;
  const second = NOW / 1000;
  revocations.add([
    { peer: 'ada', time: NOW - 2000 },
    { peer: 'bob', time: NOW - 1000 },
    { peer: 'ada', time: NOW },
  ]);
  assert.deepEqual([...expiries.keys()], ['bob', 'ada']);
  assert.equal(expiries.get('ada'), second + DAY);
  // Without a timer the next list clears what has expired
  const old = NOW - (DAY + 1) * 1000;
  const past = new Revocations(DAY);
  past.add([{ peer: 'ada', time: old }]);
  past.add([]);
  assert.equal(past.expiries.size, 0);
});

test('an invalid list of revocations changes nothing', async (t) => {
  const { ice } = fixture(t);
  const valid = { peer: 'ada', time: NOW };
  for (const list of [undefined, null, valid, 'ada']) {
    assert.throws(() => ice.revoke(list), /^Error: revocations must/);
  }
  for (const peer of ['', 'team.7', 'a'.repeat(129), 7, undefined]) {
    const list = [valid, { peer, time: NOW }];
    assert.throws(() => ice.revoke(list), /^Error: peer must/);
  }
  for (const list of [[null], [valid, undefined], new Array(1)]) {
    assert.throws(() => ice.revoke(list), /^Error: peer must/);
  }
  const units = [NOW / 1000, NOW * 1000];
  const times = [undefined, NaN, Infinity, 0, -1, NOW + 0.5, `${NOW}`];
  for (const time of times.concat(units)) {
    const list = [valid, { peer: 'bob', time }];
    assert.throws(() => ice.revoke(list), /^Error: time must/);
  }
  assert.equal(ice.revocations.expiries.size, 0);
  const tenYears = 10 * 365 * DAY * 1000;
  ice.revoke([
    { peer: 'ada', time: NOW - tenYears },
    { peer: 'bob', time: NOW + tenYears },
  ]);
  assert.equal(ice.revocations.expiries.size, 2);
});

test('revocations before listen hold from the first packet', async (t) => {
  const listen = '127.0.0.1';
  const { ice, issue } = fixture(t, { ...turnOptions(), port: 0, listen });
  ice.revoke([{ peer: 'ada', time: NOW }]);
  await ice.listen();
  const client = await openUdp(t);
  const reply = client.next();
  const identity = issue('ada', NOW, client.port);
  client.send(packet('allocate', [TRANSPORT], identity), ice.ports.udp);
  expectCode(await reply, 401);
});
