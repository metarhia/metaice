'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { setImmediate: nextTurn } = require('node:timers/promises');

const helpers = require('./turn-helpers.js');
const { createNonce } = require('../lib/credentials.js');
const { closeSocket } = require('../lib/sockets.js');

const { loadIce, clientAuth, packet, expectCode, TRANSPORT } = helpers;
const { peerAttribute, requestPeer, channelNumber, channelPacket } = helpers;
const { appendUnsigned, assertUdpFree, reserveRange, openUdp } = helpers;
const { holdRelay, turnFixture, assertAllocated, waitUdpFree } = helpers;

const replayAllocation = async (t, transport) => {
  const { ice, stun, client, auth, port, exchange } = await turnFixture(
    t,
    transport.connect,
  );
  const binding = await exchange('binding', [], null);
  assert.equal(stun.decode(binding).kind, 'success');
  const challenge = await exchange('allocate', [TRANSPORT], null);
  expectCode(challenge, 401);
  const nonce = stun.find(stun.decode(challenge), 0x0015).value.toString();
  const identity = { ...auth, nonce };
  const transactionId = crypto.randomBytes(12);
  const success = await exchange('allocate', [TRANSPORT], identity, {
    transactionId,
  });
  expectCode(success, 0, auth.key);
  const repeated = await exchange('allocate', [TRANSPORT], identity, {
    transactionId,
  });
  assert.equal(success.equals(repeated), true);
  expectCode(await exchange('allocate', [TRANSPORT]), 437, auth.key);
  assert.equal(ice.allocations.size, 1);
  const message = stun.decode(success);
  const mapped = stun.readAddress(
    stun.find(message, 0x0020).value,
    message.transactionId,
  );
  assert.equal(mapped.port, client.port);
  assert.equal(
    ice.listeners.some((item) => item.socket.address().port === port),
    true,
  );
};

const relayData = async (t, transport) => {
  const { isStream } = transport;
  const f = await turnFixture(t, transport.connect);
  const { ice, stun, client, peer, auth, port, exchange, allocate } = f;
  const relay = await allocate();
  peer.send(Buffer.from('unauthorized'), relay.port);
  await assert.rejects(client.next(100), /timeout/);
  const send = requestPeer(peer.port, [
    { type: 0x0013, value: Buffer.from('send') },
  ]);
  const indication = packet('send', send.attributes, null, {
    transactionId: send.transactionId,
    kind: 'indication',
  });
  client.send(indication, port);
  await assert.rejects(peer.next(100), /timeout/);
  const permission = requestPeer(peer.port);
  expectCode(
    await exchange('createPermission', permission.attributes, auth, permission),
    0,
    auth.key,
  );
  const peerReply = peer.next();
  client.send(indication, port);
  assert.equal((await peerReply).toString(), 'send');
  const dataReply = client.next();
  peer.send(Buffer.from('data'), relay.port);
  const dataMessage = stun.decode(await dataReply);
  assert.equal(dataMessage.method, stun.METHODS.data);
  assert.equal(stun.find(dataMessage, 0x0013).value.toString(), 'data');
  const secondPeer = await openUdp(t);
  const otherReply = client.next();
  secondPeer.send(Buffer.from('same-IP'), relay.port);
  const otherMessage = stun.decode(await otherReply);
  const mapped = stun.readAddress(
    stun.find(otherMessage, 0x0012).value,
    otherMessage.transactionId,
  );
  assert.equal(mapped.port, secondPeer.port);
  const binding = requestPeer(peer.port, [channelNumber(0x4000)]);
  expectCode(
    await exchange('channelBind', binding.attributes, auth, binding),
    0,
    auth.key,
  );
  const channelReply = peer.next();
  client.send(channelPacket(0x4000, Buffer.from('odd'), isStream), port);
  assert.equal((await channelReply).toString(), 'odd');
  const reverse = client.next();
  peer.send(Buffer.from('back!'), relay.port);
  const frame = await reverse;
  assert.equal(frame.readUInt16BE(0), 0x4000);
  assert.equal(frame.readUInt16BE(2), 5);
  assert.equal(frame.subarray(4, 9).toString(), 'back!');
  assert.deepEqual(frame.subarray(9), Buffer.alloc(isStream ? 3 : 0));
  const channelConflict = requestPeer(secondPeer.port, [channelNumber(0x4000)]);
  expectCode(
    await exchange(
      'channelBind',
      channelConflict.attributes,
      auth,
      channelConflict,
    ),
    400,
    auth.key,
  );
  const peerConflict = requestPeer(peer.port, [channelNumber(0x4001)]);
  expectCode(
    await exchange('channelBind', peerConflict.attributes, auth, peerConflict),
    400,
    auth.key,
  );
  const allocation = ice.allocations.values().next().value;
  allocation.permissions.set('127.0.0.1', Date.now() - 1);
  client.send(channelPacket(0x4000, Buffer.from('expired'), isStream), port);
  await assert.rejects(peer.next(100), /timeout/);
  peer.send(Buffer.from('expired'), relay.port);
  await assert.rejects(client.next(100), /timeout/);
  const rebound = requestPeer(peer.port, [channelNumber(0x4000)]);
  expectCode(
    await exchange('channelBind', rebound.attributes, auth, rebound),
    0,
    auth.key,
  );
  allocation.channels.get(0x4000).expires = Date.now() - 1;
  client.send(channelPacket(0x4000, Buffer.from('expired'), isStream), port);
  await assert.rejects(peer.next(100), /timeout/);
  allocation.tokens = 0;
  allocation.sampled = Date.now() + 10000;
  client.send(indication, port);
  await assert.rejects(peer.next(100), /timeout/);
  assert.ok(allocation.dropped > 0);
  const stats = ice.stats();
  assert.equal(stats.allocations, 1);
  assert.equal(stats.sent, 7);
  assert.equal(stats.received, 16);
  assert.equal(stats.dropped, allocation.dropped);
  const lifetime = Buffer.alloc(4);
  expectCode(
    await exchange('refresh', [{ type: 0x000d, value: lifetime }]),
    0,
    auth.key,
  );
  assert.equal(ice.allocations.size, 0);
  assert.equal(ice.relayPorts.size, 0);
  assert.deepEqual(ice.stats(), {
    allocations: 0,
    sent: 0,
    received: 0,
    dropped: 0,
  });
  assert.equal(f.logs.length, 2);
  const hidden = [f.config.secret, auth.username, auth.nonce];
  for (const value of hidden) {
    assert.equal(
      f.logs.some((line) => line.includes(value)),
      false,
    );
  }
  expectCode(await exchange('refresh', []), 437, auth.key);
};

const rejectRequests = async (t, transport) => {
  const settings = { allowPrivate: false };
  const f = await turnFixture(t, transport.connect, settings);
  const { ice, client, auth, peer, exchange, allocate } = f;
  const wrong = { ...auth, key: crypto.randomBytes(16) };
  expectCode(await exchange('allocate', [TRANSPORT], wrong), 401);
  const local = { address: '127.0.0.1', port: client.port };
  const stale = {
    ...auth,
    nonce: createNonce(ice.options.secret, local, Date.now() - 601000),
  };
  expectCode(await exchange('allocate', [TRANSPORT], stale), 438, auth.key);
  await allocate();
  const permission = requestPeer(peer.port);
  expectCode(
    await exchange('createPermission', permission.attributes, auth, permission),
    403,
    auth.key,
  );
  const identity = clientAuth(ice, 'wrong-owner', client.port);
  expectCode(await exchange('refresh', [], identity), 441, identity.key);
  expectCode(await exchange('channelBind', []), 400, auth.key);
};

const exhaustRelays = async (t, transport) => {
  const reserved = await reserveRange(t, 2);
  const occupied = reserved.sockets[0];
  const occupiedPort = occupied.address().port;
  const settings = { relayPorts: reserved.range, allocationsPerPeer: 1 };
  const f = await turnFixture(t, transport.connect, { settings });
  await closeSocket(reserved.sockets[1]);
  const { ice, stun, config, auth, port, exchange, allocate } = f;
  const relay = await allocate();
  assert.equal(relay.port, occupiedPort + 1);
  const other = await transport.connect(t, port);
  const samePeer = clientAuth(ice, 'socket-peer', other.port);
  const request = packet('allocate', [TRANSPORT], samePeer);
  const reply = other.next();
  other.send(request, port);
  expectCode(await reply, 486, samePeer.key);
  const secondAuth = clientAuth(ice, 'second-peer', other.port);
  const exhausted = other.next();
  other.send(packet('allocate', [TRANSPORT], secondAuth), port);
  expectCode(await exhausted, 508, secondAuth.key);
  const lifetime = Buffer.alloc(4);
  lifetime.writeUInt32BE(0xffffffff);
  const refreshed = await exchange('refresh', [
    { type: 0x000d, value: lifetime },
  ]);
  expectCode(refreshed, 0, auth.key);
  assert.equal(
    stun.find(stun.decode(refreshed), 0x000d).value.readUInt32BE(0),
    config.allocationLifetime[1],
  );
  const allocation = ice.allocations.values().next().value;
  allocation.expires = Date.now() - 1;
  ice.sweep();
  await nextTurn();
  assert.equal(ice.allocations.size, 0);
  await ice.close();
  assert.equal(ice.listeners.length, 0);
  assert.equal(ice.timer, null);
  assert.equal(ice.relayPorts.size, 0);
};

const ignoreUnsignedTails = async (t, transport) => {
  const f = await turnFixture(t, transport.connect);
  const { ice, client, auth, port, exchange, allocate } = f;
  const signed = packet('allocate', [], auth);
  const forged = appendUnsigned(signed, TRANSPORT);
  client.send(forged, port);
  expectCode(await client.next(), 400, auth.key);
  assert.equal(ice.allocations.size, 0);
  await allocate();
  const transactionId = crypto.randomBytes(12);
  const peer = peerAttribute(transactionId, client.port);
  const request = packet('createPermission', [], auth, {
    transactionId,
  });
  const permission = appendUnsigned(request, peer);
  client.send(permission, port);
  expectCode(await client.next(), 400, auth.key);
  const allocation = ice.allocations.values().next().value;
  assert.equal(allocation.permissions.size, 0);
  const wrong = { ...auth, key: crypto.randomBytes(16) };
  const lifetime = { type: 0x000d, value: Buffer.alloc(4) };
  expectCode(await exchange('refresh', [lifetime], wrong), 401);
  assert.equal(ice.allocations.size, 1);
};

const validatePermissions = async (t, transport) => {
  const { ice, auth, exchange, allocate, peer } = await turnFixture(
    t,
    transport.connect,
    { allowPrivate: false },
  );
  await allocate();
  const transactionId = crypto.randomBytes(12);
  const allowed = peerAttribute(transactionId, peer.port, '198.51.100.1');
  const blocked = peerAttribute(transactionId, peer.port);
  expectCode(
    await exchange('createPermission', [allowed, blocked], auth, {
      transactionId,
    }),
    403,
    auth.key,
  );
  const allocation = ice.allocations.values().next().value;
  assert.equal(allocation.permissions.size, 0);
  const allowedId = crypto.randomBytes(12);
  const publicPeer = peerAttribute(allowedId, peer.port, '198.51.100.1');
  expectCode(
    await exchange('createPermission', [publicPeer], auth, {
      transactionId: allowedId,
    }),
    0,
    auth.key,
  );
  assert.equal(allocation.permissions.size, 1);
  const mappedId = crypto.randomBytes(12);
  const mapped = peerAttribute(mappedId, peer.port, '::ffff:808:808');
  expectCode(
    await exchange('createPermission', [mapped], auth, {
      transactionId: mappedId,
    }),
    403,
    auth.key,
  );
  const ipv6Id = crypto.randomBytes(12);
  const ipv6 = peerAttribute(ipv6Id, peer.port, '2001:db8::1');
  expectCode(
    await exchange('createPermission', [ipv6], auth, {
      transactionId: ipv6Id,
    }),
    443,
    auth.key,
  );
  assert.equal(allocation.permissions.size, 1);
};

const closeDuringOpen = async (t, transport) => {
  const opening = Promise.withResolvers();
  const release = () => opening.resolve();
  const f = await turnFixture(t, transport.connect, { release });
  const { ice, client, auth, port, config } = f;
  const started = holdRelay(t, opening);
  client.send(packet('allocate', [TRANSPORT], auth), port);
  await started;
  const allocation = ice.allocations.values().next().value;
  const relayPort = allocation.port;
  assert.ok(relayPort > 0);
  const closing = ice.close();
  assert.equal(ice.close(), closing);
  await nextTurn();
  assert.equal(ice.closingAllocations.size, 1);
  opening.resolve();
  await closing;
  assert.equal(ice.relayPorts.size, 0);
  assert.equal(ice.closingAllocations.size, 0);
  assert.equal(ice.timer, null);
  const replacement = loadIce({ ...config, port }).ice;
  t.after(() => replacement.close());
  await replacement.listen();
  await replacement.close();
  await assertUdpFree(relayPort);
  await assert.rejects(client.next(100), /timeout/);
  if (transport.isStream) {
    await client.closed;
    assert.deepEqual(client.errors, []);
  }
};

// An allocation with a permission and a channel for its own peer
const openRelay = async (t, transport, f, name) => {
  const { ice, port } = f;
  const client = await transport.connect(t, port);
  const auth = clientAuth(ice, name, client.port);
  const exchange = (method, attributes, identity = auth, options = {}) => {
    const reply = client.next();
    client.send(packet(method, attributes, identity, options), port);
    return reply;
  };
  const relay = assertAllocated(
    await exchange('allocate', [TRANSPORT]),
    auth.key,
  );
  const peer = await openUdp(t);
  const binding = requestPeer(peer.port, [channelNumber(0x4000)]);
  expectCode(
    await exchange('channelBind', binding.attributes, auth, binding),
    0,
    auth.key,
  );
  const sendChannel = (text) => {
    const data = Buffer.from(text);
    client.send(channelPacket(0x4000, data, transport.isStream), port);
  };
  const sendIndication = (text) => {
    const value = Buffer.from(text);
    const data = requestPeer(peer.port, [{ type: 0x0013, value }]);
    const settings = { ...data, kind: 'indication' };
    client.send(packet('send', data.attributes, null, settings), port);
  };
  const carries = async () => {
    const outbound = peer.next();
    sendChannel('out');
    assert.equal((await outbound).toString(), 'out');
    const sent = peer.next();
    sendIndication('send');
    assert.equal((await sent).toString(), 'send');
    const inbound = client.next();
    peer.send(Buffer.from('in!!'), relay.port);
    assert.equal((await inbound).subarray(4).toString(), 'in!!');
  };
  const link = { client, auth, exchange, relay, peer, carries };
  return { ...link, sendChannel, sendIndication };
};

const revokeRelay = async (t, transport) => {
  const f = await turnFixture(t, transport.connect);
  const { ice, config } = f;
  const own = await openRelay(t, transport, f, 'ada');
  const other = await openRelay(t, transport, f, 'bob');
  await own.carries();
  await other.carries();
  const time = Date.now();
  const revocations = [{ peer: 'ada', time }];
  ice.revoke(revocations);
  assert.equal(ice.allocations.size, 1);
  own.sendChannel('late');
  own.sendIndication('late');
  own.peer.send(Buffer.from('late'), own.relay.port);
  await assert.rejects(own.peer.next(100), /timeout/);
  await assert.rejects(own.client.next(100), /timeout/);
  await waitUdpFree(own.relay.port);
  await other.carries();

  if (transport.isStream) await own.client.closed;
  const again = transport.isStream
    ? await transport.connect(t, f.port)
    : own.client;
  const local = { address: '127.0.0.1', port: again.port };
  const nonce = createNonce(config.secret, local);
  const old = { ...own.auth, nonce };
  const ask = (method, attributes, identity, options) => {
    const reply = again.next();
    again.send(packet(method, attributes, identity, options), f.port);
    return reply;
  };
  const target = requestPeer(own.peer.port, [channelNumber(0x4000)]);
  const requests = {
    allocate: [TRANSPORT],
    refresh: [],
    createPermission: target.attributes,
    channelBind: target.attributes,
  };
  for (const method of Object.keys(requests)) {
    expectCode(await ask(method, requests[method], old, target), 401);
  }

  const options = { ...config, now: time + 1000, credentialTtl: 3600 };
  const issuer = { options };
  const auth = clientAuth(issuer, 'ada', again.port);
  assertAllocated(await ask('allocate', [TRANSPORT], auth), auth.key);
  ice.revoke(revocations);
  assert.equal(ice.allocations.size, 2);
  expectCode(await ask('refresh', [], auth), 0, auth.key);
  await other.carries();
};

const revokeDuringOpen = async (t, transport) => {
  const opening = Promise.withResolvers();
  const release = () => opening.resolve();
  const f = await turnFixture(t, transport.connect, { release });
  const { ice, client, auth, port } = f;
  const started = holdRelay(t, opening);
  client.send(packet('allocate', [TRANSPORT], auth), port);
  await started;
  const relayPort = ice.allocations.values().next().value.port;
  ice.revoke([{ peer: 'socket-peer', time: Date.now() }]);
  assert.equal(ice.allocations.size, 0);
  opening.resolve();
  if (transport.isStream) await client.closed;
  else expectCode(await client.next(), 508, auth.key);
  await waitUdpFree(relayPort);
  assert.equal(ice.relayPorts.size, 0);
};

const testTransport = (transport) => {
  const { name } = transport;
  const run = (scenario) => (t) => scenario(t, transport);
  const lifecycle = async (t) => {
    await t.test('challenge, replay and source mapping', run(replayAllocation));
    await t.test('permissions, Send/Data and channels', run(relayData));
    await t.test('authentication and private peers', run(rejectRequests));
    await t.test('quota, exhaustion and shutdown', run(exhaustRelays));
  };
  const title = `TURN ${name} socket lifecycle and protocol`;
  test(title, { timeout: 45000 }, lifecycle);
  const options = { timeout: 10000 };
  const tails = `${name} integrity tails cannot allocate, permit or delete`;
  test(tails, options, run(ignoreUnsignedTails));
  const permissions = `${name} permissions are atomic and block mapped peers`;
  test(permissions, options, run(validatePermissions));
  const close = `${name} close awaits an opening relay and releases its port`;
  test(close, options, run(closeDuringOpen));
  const revoke = `${name} revocation closes the relays of one peer`;
  test(revoke, options, run(revokeRelay));
  const pending = `${name} revocation closes an opening relay`;
  test(pending, options, run(revokeDuringOpen));
};

module.exports = { testTransport };
