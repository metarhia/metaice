'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { setImmediate: nextTurn } = require('node:timers/promises');

const helpers = require('./turn-helpers.js');
const { credentials, iceServers, isPrivate } = require('../metaice.js');
const { createNonce } = require('../lib/credentials.js');

const { loadIce, turnOptions, clientAuth, packet, codeOf, TRANSPORT } = helpers;
const { expectCode, peerAttribute, appendUnsigned } = helpers;
const REMOTE = { address: '127.0.0.1', port: 50000, family: 'IPv4' };

const fixture = (t, options = turnOptions()) => {
  const loaded = loadIce(options);
  t.after(() => loaded.ice.close());
  const packets = [];
  const socket = {
    transport: 'udp',
    socket: {
      address: () => ({ address: '0.0.0.0', port: 3478 }),
      send: (buffer) => packets.push(buffer),
    },
  };
  const { ice } = loaded;
  const auth = clientAuth(ice, 'peer');
  const exchange = async (method, values, identity = auth, options = {}) => {
    const buffer = packet(method, values, identity, options);
    await ice.receive(socket, buffer, REMOTE);
    return packets.at(-1);
  };
  return { ...loaded, socket, packets, auth, exchange };
};

test('TURN defaults and options keep STUN independent', async (t) => {
  const { config, packets, exchange, stun } = fixture(t, {});
  assert.equal(config.secret, '');
  assert.equal(config.publicAddress, '');
  assert.equal(config.allowPrivatePeers, false);
  assert.equal(config.port, 3478);
  assert.equal(config.relayPorts[0], 49160);
  assert.equal(config.relayPorts[1], 49359);
  await exchange('allocate', [TRANSPORT], null);
  assert.equal(packets.length, 0);
  const binding = await exchange('binding', [], null);
  assert.equal(stun.decode(binding).kind, 'success');
  assert.equal(
    iceServers({ ...config, peer: 'peer', name: 'localhost' }).length,
    1,
  );
  const loaded = loadIce({ allowPrivatePeers: false });
  assert.equal(loaded.config.allowPrivatePeers, false);
});

test('TURN authentication rejects invalid identities and nonces', async (t) => {
  const { ice, auth, exchange, config } = fixture(t);
  assert.equal(codeOf(await exchange('allocate', [], null)), 401);
  const identities = [
    { ...auth, username: 'malformed' },
    { ...auth, username: '1:peer' },
    { ...auth, realm: 'other' },
    { ...auth, key: crypto.randomBytes(16) },
  ];
  for (const identity of identities) {
    const buffer = await exchange('allocate', [TRANSPORT], identity);
    assert.equal(codeOf(buffer), 401);
  }
  const nonce = createNonce(config.secret, '127.0.0.1', Date.now() - 601000);
  expectCode(
    await exchange('allocate', [TRANSPORT], {
      ...auth,
      nonce,
    }),
    438,
    auth.key,
  );
  expectCode(
    await exchange('allocate', [TRANSPORT], {
      ...auth,
      nonce: createNonce(config.secret, '127.0.0.2'),
    }),
    438,
    auth.key,
  );
  expectCode(
    await exchange('allocate', [TRANSPORT], {
      ...auth,
      nonce: crypto.randomBytes(80).toString('base64url'),
    }),
    438,
    auth.key,
  );
  const identity = credentials({ ...config, peer: 'peer' });
  const expected = crypto
    .createHmac('sha1', config.secret)
    .update(identity.username)
    .digest('base64');
  assert.equal(identity.credential, expected);
  assert.equal(ice.allocations.size, 0);
});

test('authenticated errors retain integrity and fingerprint', async (t) => {
  const { stun, auth, exchange } = fixture(t);
  expectCode(await exchange('allocate', []), 400, auth.key);
  const tcp = { type: 0x0019, value: Buffer.from([6, 0, 0, 0]) };
  expectCode(await exchange('allocate', [tcp]), 442, auth.key);
  const family = { type: 0x0017, value: Buffer.from([2, 0, 0, 0]) };
  expectCode(await exchange('allocate', [TRANSPORT, family]), 440, auth.key);
  const unknown = { type: 0x1234, value: Buffer.alloc(0) };
  const reply = await exchange('allocate', [TRANSPORT, unknown]);
  expectCode(reply, 420, auth.key);
  assert.equal(
    stun.find(stun.decode(reply), 0x000a).value.readUInt16BE(0),
    0x1234,
  );
  expectCode(await exchange('refresh', []), 437, auth.key);
});

test('only integrity-covered attributes affect TURN state', async (t) => {
  const { ice, stun, socket, packets, auth } = fixture(t);
  const signed = packet('allocate', [], auth);
  const forged = appendUnsigned(signed, TRANSPORT);
  await ice.receive(socket, forged, REMOTE);
  expectCode(packets.at(-1), 400, auth.key);
  assert.equal(ice.allocations.size, 0);
  const unsigned = packet('refresh', [], null);
  const end = signed.length - stun.FINGERPRINT_SIZE;
  const tail = signed.subarray(20, end);
  const invalid = Buffer.concat([unsigned.subarray(0, 20), tail]);
  invalid.writeUInt16BE(invalid.length - 20, 2);
  await ice.receive(socket, invalid, REMOTE);
  assert.equal(codeOf(packets.at(-1)), 401);
});

test('private peer policy covers IPv4, IPv6 and mapped addresses', () => {
  const blocked = [
    '0.0.0.0',
    '0.1.2.3',
    '10.1.2.3',
    '100.64.1.1',
    '127.0.0.1',
    '169.254.1.1',
    '172.16.2.3',
    '192.168.1.2',
    '224.0.0.1',
    '255.255.255.255',
    '::',
    '::1',
    'fc00::1',
    'fd00::1',
    'fe80::1',
    'ff02::1',
    '::ffff:127.0.0.1',
    '::ffff:8.8.8.8',
    'localhost',
  ];
  for (const address of blocked) assert.equal(isPrivate(address), true);
  assert.equal(isPrivate('8.8.8.8'), false);
  assert.equal(isPrivate('2001:4860:4860::8888'), false);
});

test('Binding reports IPv4 for a dual-stack socket client', async (t) => {
  const { ice, stun, socket, packets } = fixture(t, {});
  const remote = { address: '::ffff:192.0.2.1', port: 50000, family: 'IPv6' };
  await ice.receive(socket, packet('binding', []), remote);
  const message = stun.decode(packets.at(-1));
  const { xorMappedAddress } = stun.ATTRIBUTES;
  const { value } = stun.find(message, xorMappedAddress);
  const mapped = stun.readAddress(value, message.transactionId);
  assert.deepEqual(mapped, {
    family: 'IPv4',
    address: '192.0.2.1',
    port: 50000,
  });
});

test('UDP allocation replay, ownership, expiry and bounded rate', async (t) => {
  const { ice, config, auth, exchange, socket, packets, logs } = fixture(t);
  const sends = [];
  let closed = 0;
  ice.openRelay = async (allocation) => {
    allocation.port = 45000;
    return {
      close: (done) => {
        closed++;
        done();
      },
      send: (data, port, address, done) => {
        sends.push({ data, port, address });
        done(null);
      },
    };
  };
  const transactionId = crypto.randomBytes(12);
  const success = await exchange('allocate', [TRANSPORT], auth, {
    transactionId,
  });
  expectCode(success, 0, auth.key);
  const replay = await exchange('allocate', [TRANSPORT], auth, {
    transactionId,
  });
  assert.equal(success.equals(replay), true);
  expectCode(await exchange('allocate', [TRANSPORT]), 437, auth.key);
  const other = clientAuth(ice, 'other');
  expectCode(await exchange('refresh', [], other), 441, other.key);
  const allocation = ice.allocations.values().next().value;
  const requestId = crypto.randomBytes(12);
  const peer = peerAttribute(requestId, 42000);
  const permission = await exchange('createPermission', [peer], auth, {
    transactionId: requestId,
  });
  expectCode(permission, 0, auth.key);
  assert.equal(allocation.permissions.has('127.0.0.1'), true);
  assert.equal(allocation.take(config.relayBitrate / 8 + 1), false);
  assert.ok(allocation.dropped > 0);
  const previous = packets.length;
  const sendId = crypto.randomBytes(12);
  const destination = peerAttribute(sendId, 43000);
  const data = { type: 0x0013, value: Buffer.from('payload') };
  const indication = packet('send', [destination, data], null, {
    transactionId: sendId,
    kind: 'indication',
  });
  await ice.receive(socket, indication, REMOTE);
  assert.equal(sends[0].port, 43000);
  assert.equal(sends[0].data.toString(), 'payload');
  assert.equal(packets.length, previous);
  allocation.fromPeer(Buffer.from('reply'), REMOTE);
  const stats = ice.stats();
  assert.equal(stats.allocations, 1);
  assert.equal(stats.sent, 7);
  assert.equal(stats.received, 5);
  assert.equal(stats.dropped, allocation.dropped);
  stats.sent = 0;
  assert.equal(ice.stats().sent, 7);
  allocation.permissions.set('127.0.0.1', Date.now() - 1);
  await ice.receive(socket, indication, REMOTE);
  assert.equal(sends.length, 1);
  allocation.expires = Date.now() - 1;
  ice.sweep();
  await nextTurn();
  assert.equal(ice.allocations.size, 0);
  assert.equal(closed, 1);
  assert.deepEqual(ice.stats(), {
    allocations: 0,
    sent: 0,
    received: 0,
    dropped: 0,
  });
  assert.equal(logs.length, 2);
  assert.match(logs[0], /^TURN create peer=peer client=udp relay=udp:/);
  assert.match(logs[1], /^TURN delete peer=peer client=udp relay=udp:/);
  const hidden = [auth.username, auth.key.toString('hex'), 'payload', 'reply'];
  const credential = credentials({ ...config, peer: 'peer' }).credential;
  hidden.push(credential);
  for (const value of hidden) {
    assert.equal(
      logs.some((line) => line.includes(value)),
      false,
    );
  }
  assert.equal(
    logs.some((line) => line.includes(config.secret)),
    false,
  );
  assert.equal(
    logs.some((line) => line.includes(auth.nonce)),
    false,
  );
  ice.sweep(Date.now() + 41000);
  assert.equal(ice.responses.size, 0);
});

test('Pending Allocate replay shares one bind and response', async (t) => {
  const { ice, socket, packets, auth } = fixture(t);
  const { promise, resolve } = Promise.withResolvers();
  let binds = 0;
  ice.openRelay = async (allocation) => {
    binds++;
    allocation.port = 45000;
    await promise;
    return { close: (done) => done() };
  };
  const request = packet('allocate', [TRANSPORT], auth);
  const first = ice.receive(socket, request, REMOTE);
  const repeated = ice.receive(socket, request, REMOTE);
  assert.equal(binds, 1);
  const another = packet('allocate', [TRANSPORT], auth);
  await ice.receive(socket, another, REMOTE);
  expectCode(packets.at(-1), 437, auth.key);
  resolve();
  await Promise.all([first, repeated]);
  assert.equal(packets.at(-1).equals(packets.at(-2)), true);
  assert.equal(ice.allocations.size, 1);
  await ice.close();
  assert.equal(ice.allocations.size, 0);
});

test('Permissions enforce family, atomicity and integrity', async (t) => {
  const f = fixture(t, turnOptions(false));
  const { ice, auth, exchange, socket, packets } = f;
  ice.openRelay = async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  };
  await exchange('allocate', [TRANSPORT]);
  const allocation = ice.allocations.values().next().value;
  const transactionId = crypto.randomBytes(12);
  const publicPeer = peerAttribute(transactionId, 9000, '198.51.100.1');
  const privatePeer = peerAttribute(transactionId, 9000, '192.168.0.1');
  expectCode(
    await exchange('createPermission', [publicPeer, privatePeer], auth, {
      transactionId,
    }),
    403,
    auth.key,
  );
  assert.equal(allocation.permissions.size, 0);
  const v6Id = crypto.randomBytes(12);
  const ipv6 = peerAttribute(v6Id, 9000, '2001:db8::1');
  expectCode(
    await exchange('createPermission', [ipv6], auth, {
      transactionId: v6Id,
    }),
    443,
    auth.key,
  );
  const forgedId = crypto.randomBytes(12);
  const forgedPeer = peerAttribute(forgedId, 9000, '198.51.100.1');
  const signed = packet('createPermission', [], auth, {
    transactionId: forgedId,
  });
  const forged = appendUnsigned(signed, forgedPeer);
  await ice.receive(socket, forged, REMOTE);
  expectCode(packets.at(-1), 400, auth.key);
  assert.equal(allocation.permissions.size, 0);
  const expiry = allocation.expires;
  const invalid = packet(
    'refresh',
    [{ type: 0x000d, value: Buffer.alloc(4) }],
    { ...auth, key: crypto.randomBytes(16) },
  );
  await ice.receive(socket, invalid, REMOTE);
  assert.equal(codeOf(packets.at(-1)), 401);
  assert.equal(ice.allocations.size, 1);
  assert.equal(allocation.expires, expiry);
  const permittedId = crypto.randomBytes(12);
  const permitted = peerAttribute(permittedId, 9000, '198.51.100.1');
  expectCode(
    await exchange('createPermission', [permitted], auth, {
      transactionId: permittedId,
    }),
    0,
    auth.key,
  );
  assert.equal(allocation.permissions.size, 1);
  const mappedId = crypto.randomBytes(12);
  const mapped = peerAttribute(mappedId, 9000, '::ffff:808:808');
  expectCode(
    await exchange('createPermission', [mapped], auth, {
      transactionId: mappedId,
    }),
    403,
    auth.key,
  );
  assert.equal(allocation.permissions.size, 1);
  await ice.close();
});

test('close waits for pending Allocate and replay cleanup', async (t) => {
  const { ice, auth, socket, packets } = fixture(t);
  const opening = Promise.withResolvers();
  let closed = 0;
  ice.openRelay = async (allocation) => {
    allocation.port = 45000;
    await opening.promise;
    return {
      close: (done) => {
        closed++;
        done();
      },
    };
  };
  const buffer = packet('allocate', [TRANSPORT], auth);
  const first = ice.receive(socket, buffer, REMOTE);
  const replay = ice.receive(socket, buffer, REMOTE);
  const closing = ice.close();
  assert.equal(ice.close(), closing);
  assert.equal(ice.allocations.size, 0);
  assert.equal(closed, 0);
  assert.equal(ice.closingAllocations.size, 1);
  opening.resolve();
  await Promise.all([first, replay, closing]);
  assert.equal(closed, 1);
  assert.equal(packets.length, 0);
  assert.equal(ice.closingAllocations.size, 0);
  assert.equal(ice.pendingRequests.size, 0);
  assert.equal(ice.responses.size, 0);
  assert.equal(ice.timer, null);
});

test('close awaits allocations already removed by sweep', async (t) => {
  const { ice, exchange } = fixture(t);
  const closing = Promise.withResolvers();
  let finish = null;
  let closed = 0;
  ice.openRelay = async (allocation) => {
    allocation.port = 45000;
    return {
      close: (done) => {
        finish = done;
        closed++;
      },
    };
  };
  await exchange('allocate', [TRANSPORT]);
  const allocation = ice.allocations.values().next().value;
  allocation.expires = Date.now() - 1;
  ice.sweep();
  assert.equal(ice.allocations.size, 0);
  assert.equal(ice.closingAllocations.size, 1);
  const shutdown = async () => {
    await ice.close();
    closing.resolve();
  };
  const stopped = shutdown();
  await nextTurn();
  assert.equal(closed, 1);
  assert.equal(ice.closingAllocations.size, 1);
  assert.equal(allocation.close(), allocation.close());
  finish();
  await stopped;
  await closing.promise;
  assert.equal(ice.closingAllocations.size, 0);
});

test('failed relay opens release allocation ownership', async (t) => {
  const { ice, auth, exchange } = fixture(t);
  ice.openRelay = async () => {
    throw new Error('relay bind failed');
  };
  expectCode(await exchange('allocate', [TRANSPORT]), 508, auth.key);
  assert.equal(ice.allocations.size, 0);
  assert.equal(ice.closingAllocations.size, 0);
  assert.deepEqual(ice.stats(), {
    allocations: 0,
    sent: 0,
    received: 0,
    dropped: 0,
  });
});

test('transaction collisions drop and cache stays bounded', async (t) => {
  const { ice, socket, auth, packets, exchange } = fixture(t);
  const transactionId = crypto.randomBytes(12);
  const first = await exchange('allocate', [], auth, { transactionId });
  expectCode(first, 400, auth.key);
  const count = packets.length;
  await exchange('allocate', [TRANSPORT], auth, { transactionId });
  assert.equal(packets.length, count);
  const collision = packet('refresh', [], null, { transactionId });
  await ice.receive(socket, collision, REMOTE);
  assert.equal(packets.length, count);
  const end = 8192 - ice.responses.size;
  for (let i = 0; i < end; i++) {
    await exchange('allocate', []);
  }
  assert.equal(ice.responses.size, 8192);
  const before = packets.length;
  await exchange('refresh', []);
  assert.equal(packets.length, before);
  ice.sweep(Date.now() + 41000);
  assert.equal(ice.responses.size, 0);
});
