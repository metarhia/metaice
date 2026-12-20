'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const net = require('node:net');
const os = require('node:os');
const { setImmediate: nextTurn } = require('node:timers/promises');

const helpers = require('./turn-helpers.js');
const { credentials, iceServers, isPrivate } = require('../metaice.js');
const { createNonce } = require('../lib/credentials.js');
const { addressGroup } = require('../lib/addresses.js');

const { loadIce, turnOptions, clientAuth, packet, codeOf, TRANSPORT } = helpers;
const { expectCode, peerAttribute, appendUnsigned } = helpers;
const { channelNumber, channelPacket, mockRelay } = helpers;
const REMOTE = { address: '127.0.0.1', port: 50000, family: 'IPv4' };

const fixture = (t, options = turnOptions()) => {
  const loaded = loadIce(options);
  t.after(() => loaded.ice.close());
  const packets = [];
  const socket = {
    address: () => ({ address: '0.0.0.0', port: 3478 }),
    send: (buffer) => packets.push(buffer),
  };
  const { ice } = loaded;
  const isTurn = Boolean(ice.options.secret);
  const auth = isTurn ? clientAuth(ice, 'peer', REMOTE.port) : null;
  const exchange = async (method, values, identity = auth, options = {}) => {
    const buffer = packet(method, values, identity, options);
    await ice.receiveDatagram(socket, buffer, REMOTE);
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

test('TURN validates relay ports when the server is created', () => {
  const invalid = [
    [0, 0],
    [-1, 2],
    [2, 1],
    [1, 65536],
    [1.5, 2],
    [1, 2.5],
    ['1', 2],
    [1],
    [1, 2, 3],
    null,
  ];
  for (const relayPorts of invalid) {
    assert.throws(() => loadIce({ relayPorts }), /relayPorts/);
  }
  const relayPorts = [1, 65535];
  const { config } = loadIce({ port: 0, relayPorts });
  assert.equal(config.port, 0);
  assert.deepEqual(config.relayPorts, relayPorts);
});

test('TURN authenticates peers of 1 and 128 characters', async (t) => {
  const { ice, exchange } = fixture(t);
  for (const peer of ['a', 'Az0_-'.padEnd(128, 'x')]) {
    const auth = clientAuth(ice, peer, REMOTE.port);
    expectCode(await exchange('refresh', [], auth), 437, auth.key);
  }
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
  const nonce = createNonce(config.secret, REMOTE, Date.now() - 601000);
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
      nonce: createNonce(config.secret, { ...REMOTE, address: '127.0.0.2' }),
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
  await ice.receiveDatagram(socket, forged, REMOTE);
  expectCode(packets.at(-1), 400, auth.key);
  assert.equal(ice.allocations.size, 0);
  const unsigned = packet('refresh', [], null);
  const end = signed.length - stun.FINGERPRINT_SIZE;
  const tail = signed.subarray(20, end);
  const invalid = Buffer.concat([unsigned.subarray(0, 20), tail]);
  invalid.writeUInt16BE(invalid.length - 20, 2);
  await ice.receiveDatagram(socket, invalid, REMOTE);
  assert.equal(codeOf(packets.at(-1)), 401);
});

test('private peer policy covers IPv4, IPv6 and their IPv6 forms', () => {
  const blocked = [
    '0.0.0.0',
    '0.1.2.3',
    '10.1.2.3',
    '100.64.1.1',
    '127.0.0.1',
    '169.254.1.1',
    '172.16.2.3',
    '192.0.0.0',
    '192.0.0.8',
    '192.0.0.255',
    '192.168.1.2',
    '198.18.0.0',
    '198.19.255.255',
    '224.0.0.1',
    '255.255.255.255',
    '::',
    '::1',
    '::7f00:1',
    '::a00:1',
    '::ffff:ffff',
    'fc00::1',
    'fd00::1',
    'fe80::1',
    'fec0::1',
    'feff::1',
    'ff02::1',
    '::ffff:127.0.0.1',
    '::ffff:8.8.8.8',
    '64:ff9b::a00:1',
    '64:ff9b::7f00:1',
    '64:ff9b::10.0.0.1',
    '64:FF9B::C0A8:1',
    '64:ff9b:0:0:0:0:a9fe:101',
    '0064:ff9b::a00:1',
    '064:FF9B:0::7f00:1',
    '64:ff9b:1::',
    '64:ff9b:1:ffff:ffff:ffff:ffff:ffff',
    '2001::',
    '2001:0:808:808::1',
    '2001:0:ffff:ffff:ffff:ffff:ffff:ffff',
    '2002::',
    '2002:7f00:1::',
    '2002:a00:1::1',
    '2002:808:808::1',
    'localhost',
    '',
  ];
  const allowed = [
    '8.8.8.8',
    '191.255.255.255',
    '192.0.1.0',
    '192.0.2.1',
    '198.17.255.255',
    '198.20.0.0',
    '198.51.100.1',
    '2001:4860:4860::8888',
    '2001:1::1',
    '2001:db8::1',
    '::1:0:0:1',
    '64:ff9b::808:808',
    '64:ff9b::8.8.8.8',
    '0064:FF9B::808:808',
    '64:ff9b:2::1',
    '2003::1',
    'fbff::1',
    'fe7f::1',
  ];
  for (const address of blocked) {
    assert.equal(isPrivate(address), true, address);
  }
  for (const address of allowed) {
    assert.equal(isPrivate(address), false, address);
  }
});

test('connection limits group IPv4 by address and IPv6 by /64', () => {
  assert.equal(addressGroup('192.0.2.1'), '192.0.2.1');
  assert.equal(addressGroup('::ffff:192.0.2.1'), '192.0.2.1');
  assert.notEqual(addressGroup('::ffff:192.0.2.2'), '192.0.2.1');
  const group = addressGroup('2001:db8:1:2::1');
  assert.equal(addressGroup('2001:db8:1:2:ffff:ffff:ffff:ffff'), group);
  assert.equal(addressGroup('2001:DB8:1:2::9'), group);
  assert.notEqual(addressGroup('2001:db8:1:3::1'), group);
});

test('Binding reports IPv4 for a dual-stack socket client', async (t) => {
  const { ice, stun, socket, packets } = fixture(t, {});
  const remote = { address: '::ffff:192.0.2.1', port: 50000, family: 'IPv6' };
  await ice.receiveDatagram(socket, packet('binding', []), remote);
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
  mockRelay(t, async (allocation) => {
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
  });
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
  const other = clientAuth(ice, 'other', REMOTE.port);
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
  await ice.receiveDatagram(socket, indication, REMOTE);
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
  await ice.receiveDatagram(socket, indication, REMOTE);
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
});

test('Pending Allocate replay shares one bind and response', async (t) => {
  const { ice, socket, packets, auth } = fixture(t);
  const { promise, resolve } = Promise.withResolvers();
  let binds = 0;
  mockRelay(t, async (allocation) => {
    binds++;
    allocation.port = 45000;
    await promise;
    return { close: (done) => done() };
  });
  const request = packet('allocate', [TRANSPORT], auth);
  const first = ice.receiveDatagram(socket, request, REMOTE);
  const repeated = ice.receiveDatagram(socket, request, REMOTE);
  assert.equal(binds, 1);
  const another = packet('allocate', [TRANSPORT], auth);
  await ice.receiveDatagram(socket, another, REMOTE);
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
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  });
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
  await ice.receiveDatagram(socket, forged, REMOTE);
  expectCode(packets.at(-1), 400, auth.key);
  assert.equal(allocation.permissions.size, 0);
  const expiry = allocation.expires;
  const invalid = packet(
    'refresh',
    [{ type: 0x000d, value: Buffer.alloc(4) }],
    { ...auth, key: crypto.randomBytes(16) },
  );
  await ice.receiveDatagram(socket, invalid, REMOTE);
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

test('a private peer stays refused on every way', async (t) => {
  const f = fixture(t, turnOptions(false));
  const { ice, socket, auth, packets, exchange } = f;
  const sends = [];
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return {
      close: (done) => done(),
      send: (data, port, address, done) => {
        sends.push(address);
        done(null);
      },
    };
  });
  expectCode(await exchange('allocate', [TRANSPORT]), 0, auth.key);
  const allocation = ice.allocations.values().next().value;
  const privatePeer = { address: '10.0.0.1', port: 9000 };
  const publicPeer = { address: '198.51.100.1', port: 9000 };
  const channel = channelNumber(0x4000);
  const request = (method, address, values = []) => {
    const transactionId = crypto.randomBytes(12);
    const peer = peerAttribute(transactionId, 9000, address);
    const attributes = values.concat([peer]);
    return exchange(method, attributes, auth, { transactionId });
  };
  const send = (address) => {
    const transactionId = crypto.randomBytes(12);
    const destination = peerAttribute(transactionId, 9000, address);
    const data = { type: 0x0013, value: Buffer.from('payload') };
    const options = { transactionId, kind: 'indication' };
    const indication = packet('send', [destination, data], null, options);
    return ice.receiveDatagram(socket, indication, REMOTE);
  };
  const channelData = channelPacket(0x4000, Buffer.from('data'));
  const relayAll = async (peer) => {
    await send(peer.address);
    await ice.receiveDatagram(socket, channelData, REMOTE);
    allocation.fromPeer(Buffer.from('reply'), peer);
  };
  const permitted = await request('createPermission', privatePeer.address);
  expectCode(permitted, 403, auth.key);
  const bound = await request('channelBind', privatePeer.address, [channel]);
  expectCode(bound, 403, auth.key);
  assert.equal(allocation.permissions.size, 0);
  assert.equal(allocation.channels.size, 0);
  const before = packets.length;
  await relayAll(privatePeer);
  await send('::ffff:10.0.0.1');
  assert.deepEqual(sends, []);
  assert.equal(packets.length, before);
  const open = await request('channelBind', publicPeer.address, [channel]);
  expectCode(open, 0, auth.key);
  const opened = packets.length;
  await relayAll(publicPeer);
  assert.deepEqual(sends, [publicPeer.address, publicPeer.address]);
  assert.equal(packets.length, opened + 1);
  allocation.permissions.set(publicPeer.address, Date.now() - 1);
  await relayAll(publicPeer);
  assert.equal(sends.length, 2);
  assert.equal(packets.length, opened + 1);
  assert.throws(() => {
    ice.options.allowPrivatePeers = true;
  }, TypeError);
  assert.equal(ice.options.allowPrivatePeers, false);
});

test('ChannelBind counts the permissions it adds', async (t) => {
  const { ice, auth, exchange } = fixture(t, turnOptions(false));
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  });
  await exchange('allocate', [TRANSPORT]);
  const allocation = ice.allocations.values().next().value;
  const expires = Date.now() + 60000;
  for (let i = 0; i < 1024; i++) {
    const address = `198.51.${Math.floor(i / 256)}.${i % 256}`;
    allocation.permissions.set(address, expires);
  }
  const bind = (number, address) => {
    const transactionId = crypto.randomBytes(12);
    const peer = peerAttribute(transactionId, 9000, address);
    const values = [channelNumber(number), peer];
    return exchange('channelBind', values, auth, { transactionId });
  };
  expectCode(await bind(0x4000, '203.0.113.1'), 508, auth.key);
  assert.equal(allocation.permissions.size, 1024);
  assert.equal(allocation.channels.size, 0);
  expectCode(await bind(0x4000, '198.51.0.1'), 0, auth.key);
  assert.equal(allocation.permissions.size, 1024);
  // Expired permissions leave their places without a sweep
  allocation.permissions.set('198.51.0.2', Date.now() - 1);
  expectCode(await bind(0x4001, '203.0.113.1'), 0, auth.key);
  assert.equal(allocation.permissions.has('198.51.0.2'), false);
  expectCode(await bind(0x4002, '203.0.113.2'), 508, auth.key);
});

test('an expired channel gives its number and its peer back', async (t) => {
  const { ice, auth, packets, exchange } = fixture(t, turnOptions(false));
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  });
  await exchange('allocate', [TRANSPORT]);
  const allocation = ice.allocations.values().next().value;
  const first = { address: '198.51.100.1', port: 9000 };
  const second = { address: '198.51.100.2', port: 9000 };
  const bind = async (number, { address, port }) => {
    const transactionId = crypto.randomBytes(12);
    const peer = peerAttribute(transactionId, port, address);
    const values = [channelNumber(number), peer];
    const options = { transactionId };
    return codeOf(await exchange('channelBind', values, auth, options));
  };
  const channelOf = (peer) => {
    allocation.fromPeer(Buffer.from('data'), peer);
    return packets.at(-1).readUInt16BE(0);
  };
  assert.equal(await bind(0x4000, first), 0);
  assert.equal(await bind(0x4000, second), 400);
  assert.equal(await bind(0x4001, first), 400);
  allocation.channels.get(0x4000).expires = Date.now() - 1;
  assert.equal(await bind(0x4001, first), 0);
  assert.equal(await bind(0x4000, second), 0);
  assert.equal(channelOf(first), 0x4001);
  assert.equal(channelOf(second), 0x4000);
});

test('requests follow the checks of RFC 8489 and RFC 8656', async (t) => {
  const { ice, stun, socket, auth, packets, exchange } = fixture(t);
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  });
  const dontFragment = { type: 0x001a, value: Buffer.alloc(0) };
  const rejected = await exchange('allocate', [TRANSPORT, dontFragment]);
  expectCode(rejected, 420, auth.key);
  const type = stun.typeOf(stun.METHODS.allocate, 'request');
  const transactionId = crypto.randomBytes(12);
  const username = { type: 0x0006, value: Buffer.from(auth.username) };
  const values = { type, transactionId, attributes: [username], key: auth.key };
  await ice.receiveDatagram(socket, stun.encode(values), REMOTE);
  expectCode(packets.at(-1), 400);
  const reply = stun.decode(packets.at(-1));
  assert.equal(stun.find(reply, 0x0008), undefined);
  // The nonce belongs to the port of the client, not only to its address
  const other = clientAuth(ice, 'peer', REMOTE.port + 1);
  const foreign = await exchange('allocate', [TRANSPORT], other);
  expectCode(foreign, 438, auth.key);
  expectCode(await exchange('allocate', [TRANSPORT]), 0, auth.key);
  const family = { type: 0x0017, value: Buffer.from([2, 0, 0, 0]) };
  expectCode(await exchange('refresh', [family]), 443, auth.key);
  family.value[0] = 1;
  expectCode(await exchange('refresh', [family]), 0, auth.key);
  const answered = packets.length;
  const unsupported = stun.encode({
    type: stun.typeOf(0x00a, 'request'),
    transactionId,
    attributes: [],
  });
  await ice.receiveDatagram(socket, unsupported, REMOTE);
  assert.equal(packets.length, answered);
});

test('relays refuse the listeners of the server as peers', async (t) => {
  const sends = [];
  const allocated = async (options, values = []) => {
    const f = fixture(t, { ...turnOptions(false), ...options });
    mockRelay(t, async (allocation) => {
      allocation.port = 45000;
      const send = (data, port, address, done) => {
        sends.push(`${address}:${port}`);
        done(null);
      };
      return { close: (done) => done(), send };
    });
    await f.exchange('allocate', [TRANSPORT].concat(values));
    return f;
  };
  const request = (f, method, address, port, values = []) => {
    const transactionId = crypto.randomBytes(12);
    const peer = peerAttribute(transactionId, port, address);
    const attributes = values.concat([peer]);
    return f.exchange(method, attributes, f.auth, { transactionId });
  };
  const send = (f, address, port) => {
    const transactionId = crypto.randomBytes(12);
    const peer = peerAttribute(transactionId, port, address);
    const data = { type: 0x0013, value: Buffer.from('payload') };
    const options = { transactionId, kind: 'indication' };
    const indication = packet('send', [peer, data], null, options);
    return f.ice.receiveDatagram(f.socket, indication, REMOTE);
  };
  const publicAddress = '198.51.100.7';
  const listen = '203.0.113.9';
  const f = await allocated({ publicAddress, listen, tlsPort: 5349 });
  const channel = [channelNumber(0x4000)];
  const refused = [
    await request(f, 'channelBind', publicAddress, 3478, channel),
    await request(f, 'channelBind', publicAddress, 5349, channel),
    await request(f, 'channelBind', listen, 3478, channel),
  ];
  for (const reply of refused) expectCode(reply, 403, f.auth.key);
  // A permission opens an address, the port of its request means nothing
  for (const port of [0, 3478]) {
    const reply = await request(f, 'createPermission', publicAddress, port);
    expectCode(reply, 0, f.auth.key);
  }
  const noPort = await request(f, 'channelBind', publicAddress, 0, channel);
  expectCode(noPort, 400, f.auth.key);
  await send(f, publicAddress, 0);
  await send(f, publicAddress, 3478);
  await send(f, publicAddress, 45001);
  assert.deepEqual(sends, [`${publicAddress}:45001`]);
  const ipv6 = { type: 0x0017, value: Buffer.from([2, 0, 0, 0]) };
  const v6 = await allocated({ publicAddress: '2001:db8::7' }, [ipv6]);
  const own = await request(v6, 'channelBind', '2001:db8::7', 3478, channel);
  expectCode(own, 403, v6.auth.key);
  const bound = await request(v6, 'channelBind', '2001:db8::7', 45001, channel);
  expectCode(bound, 0, v6.auth.key);
});

test('listeners of an impress thread are refused as peers', async (t) => {
  const entry = (address) => {
    const family = net.isIP(address) === 4 ? 'IPv4' : 'IPv6';
    return { address, family, internal: false, scopeid: 0 };
  };
  const ports = ['198.51.100.7', '198.51.100.8', '2001:DB8:0:0::7'];
  t.mock.method(os, 'networkInterfaces', () => ({ eth0: ports.map(entry) }));
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  });
  // Nothing in the options names port 5000, only the socket knows it
  const options = { ...turnOptions(), publicAddress: '' };
  const { ice, packets } = fixture(t, options);
  const socket = {
    address: () => ({ address: '0.0.0.0', port: 5000 }),
    send: (buffer) => packets.push(buffer),
  };
  const bind = async (remote, number, address, port) => {
    const auth = clientAuth(ice, 'peer', remote.port);
    const transactionId = crypto.randomBytes(12);
    const peer = peerAttribute(transactionId, port, address);
    const values = [channelNumber(number), peer];
    const buffer = packet('channelBind', values, auth, { transactionId });
    await ice.receiveDatagram(socket, buffer, remote);
    return codeOf(packets.at(-1));
  };
  const allocate = async (remote, values) => {
    const auth = clientAuth(ice, 'peer', remote.port);
    const buffer = packet('allocate', [TRANSPORT, ...values], auth);
    await ice.receiveDatagram(socket, buffer, remote);
    expectCode(packets.at(-1), 0, auth.key);
  };
  await allocate(REMOTE, []);
  const own = ['198.51.100.7', '198.51.100.8', '0.0.0.0', '127.0.0.1'];
  for (const address of own.concat(['127.1.2.3'])) {
    assert.equal(await bind(REMOTE, 0x4000, address, 5000), 403, address);
  }
  assert.equal(await bind(REMOTE, 0x4000, '198.51.100.8', 45001), 0);
  assert.equal(await bind(REMOTE, 0x4001, '203.0.113.1', 5000), 0);
  const second = { ...REMOTE, port: 50001 };
  const ipv6 = { type: 0x0017, value: Buffer.from([2, 0, 0, 0]) };
  await allocate(second, [ipv6]);
  assert.equal(await bind(second, 0x4000, '2001:db8::7', 5000), 403);
  assert.equal(await bind(second, 0x4000, '::', 5000), 403);
  assert.equal(await bind(second, 0x4000, '2001:db8::7', 45001), 0);
});

test('an IPv6 peer is known by the address its socket reports', async (t) => {
  const options = { ...turnOptions(false), publicAddress: '2001:db8::7' };
  const { ice, stun, auth, packets, exchange } = fixture(t, options);
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  });
  const ipv6 = { type: 0x0017, value: Buffer.from([2, 0, 0, 0]) };
  expectCode(await exchange('allocate', [TRANSPORT, ipv6]), 0, auth.key);
  const allocation = ice.allocations.values().next().value;
  const transactionId = crypto.randomBytes(12);
  const peer = peerAttribute(transactionId, 9000, '2001:db8:0:0:1:0:0:5');
  const values = [channelNumber(0x4000), peer];
  const bound = await exchange('channelBind', values, auth, { transactionId });
  expectCode(bound, 0, auth.key);
  const address = '2001:db8::1:0:0:5';
  allocation.fromPeer(Buffer.from('channel'), { address, port: 9000 });
  assert.equal(packets.at(-1).readUInt16BE(0), 0x4000);
  allocation.fromPeer(Buffer.from('data'), { address, port: 9001 });
  const message = stun.decode(packets.at(-1));
  assert.equal(message.method, stun.METHODS.data);
  const { value } = stun.find(message, stun.ATTRIBUTES.xorPeerAddress);
  const source = stun.readAddress(value, message.transactionId);
  assert.equal(source.address, '2001:db8:0:0:1:0:0:5');
});

test('close waits for pending Allocate and replay cleanup', async (t) => {
  const { ice, auth, socket, packets } = fixture(t);
  const opening = Promise.withResolvers();
  let closed = 0;
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    await opening.promise;
    return {
      close: (done) => {
        closed++;
        done();
      },
    };
  });
  const buffer = packet('allocate', [TRANSPORT], auth);
  const first = ice.receiveDatagram(socket, buffer, REMOTE);
  const replay = ice.receiveDatagram(socket, buffer, REMOTE);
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
  assert.equal(ice.timer, null);
});

test('close awaits allocations already removed by sweep', async (t) => {
  const { ice, exchange } = fixture(t);
  const closing = Promise.withResolvers();
  let finish = null;
  let closed = 0;
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return {
      close: (done) => {
        finish = done;
        closed++;
      },
    };
  });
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
  mockRelay(t, async () => {
    throw new Error('relay bind failed');
  });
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

test('repeated Allocate gets the first response, others get 437', async (t) => {
  const { ice, socket, auth, packets, exchange } = fixture(t);
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  });
  const transactionId = crypto.randomBytes(12);
  const rejected = await exchange('allocate', [], auth, { transactionId });
  expectCode(rejected, 400, auth.key);
  const success = await exchange('allocate', [TRANSPORT], auth, {
    transactionId,
  });
  expectCode(success, 0, auth.key);
  const reused = await exchange('allocate', [], auth, { transactionId });
  assert.equal(reused.equals(success), true);
  const other = clientAuth(ice, 'other', REMOTE.port);
  const stranger = await exchange('allocate', [TRANSPORT], other, {
    transactionId,
  });
  expectCode(stranger, 437, other.key);
  const unsigned = packet('allocate', [TRANSPORT], null, { transactionId });
  await ice.receiveDatagram(socket, unsigned, REMOTE);
  assert.equal(codeOf(packets.at(-1)), 401);
  assert.equal(ice.allocations.size, 1);
});

test('Refresh with lifetime zero deletes, a repeat gets 437', async (t) => {
  const { ice, stun, auth, exchange } = fixture(t);
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  });
  expectCode(await exchange('allocate', [TRANSPORT]), 0, auth.key);
  const transactionId = crypto.randomBytes(12);
  const zero = { type: 0x000d, value: Buffer.alloc(4) };
  const deleted = await exchange('refresh', [zero], auth, { transactionId });
  expectCode(deleted, 0, auth.key);
  const lifetime = stun.find(stun.decode(deleted), 0x000d).value;
  assert.equal(lifetime.readUInt32BE(0), 0);
  assert.equal(ice.allocations.size, 0);
  const repeated = await exchange('refresh', [zero], auth, { transactionId });
  expectCode(repeated, 437, auth.key);
});

test('a flood of requests keeps others answered', async (t) => {
  const { ice, socket, packets } = fixture(t);
  mockRelay(t, async (allocation) => {
    allocation.port = 45000;
    return { close: (done) => done() };
  });
  const flooder = clientAuth(ice, 'flooder', REMOTE.port);
  const count = 8193;
  for (let i = 0; i < count; i++) {
    const refresh = packet('refresh', [], flooder);
    await ice.receiveDatagram(socket, refresh, REMOTE);
  }
  assert.equal(packets.length, count);
  assert.equal(codeOf(packets.at(-1)), 437);
  const remote = { ...REMOTE, port: 50001 };
  const honest = clientAuth(ice, 'honest', remote.port);
  const allocate = packet('allocate', [TRANSPORT], honest);
  await ice.receiveDatagram(socket, allocate, remote);
  expectCode(packets.at(-1), 0, honest.key);
});

test('the 401 challenge stays small', async (t) => {
  const { stun, exchange } = fixture(t);
  const challenge = await exchange('allocate', [], null);
  assert.equal(codeOf(challenge), 401);
  const nonce = stun.find(stun.decode(challenge), 0x0015).value;
  assert.equal(nonce.length, 27);
  assert.equal(challenge.length, 92);
});
