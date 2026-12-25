'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { setTimeout: delay } = require('node:timers/promises');
const { setImmediate: nextTurn } = require('node:timers/promises');
const { once } = require('node:events');

const { stun } = require('../metaice.js');
const { closeSocket } = require('../lib/sockets.js');
const helpers = require('./turn-helpers.js');
const { testTransport } = require('./turn-cases.js');

const { loadIce, turnOptions, clientAuth, packet, TRANSPORT } = helpers;
const { expectCode, requestPeer, channelNumber, channelPacket } = helpers;
const { assertAllocated, assertUdpFree, reserveRange, listenTcp } = helpers;
const { openUdp, openFrames, holdRelay, mockRelay } = helpers;
const { turnFixture } = helpers;
const TLS_PATHS = {
  key: path.join(__dirname, 'fixtures/turn-key.pem'),
  cert: path.join(__dirname, 'fixtures/turn-cert.pem'),
};

const reserveTcp = async (t) => {
  const server = await listenTcp();
  const release = () => closeSocket(server);
  t.after(release);
  return { port: server.address().port, release };
};

const waitFor = async (predicate) => {
  for (let i = 0; i < 100; i++) {
    if (predicate()) return;
    await delay(10);
  }
  assert.fail('Server cleanup did not complete');
};

const stream = async (t, port, tlsOptions = null) => {
  const options = { port, host: '127.0.0.1', ...tlsOptions };
  const socket = tlsOptions ? tls.connect(options) : net.connect(options);
  const errors = [];
  socket.on('error', (error) => errors.push(error));
  const closed = new Promise((resolve) => {
    socket.once('close', resolve);
  });
  const close = async () => {
    socket.destroy();
    await closed;
  };
  t.after(close);
  const next = openFrames(socket);
  await once(socket, tlsOptions ? 'secureConnect' : 'connect');
  socket.setNoDelay(true);
  const send = (buffer) => socket.write(buffer);
  return { socket, next, send, port: socket.localPort, closed, close, errors };
};

const fixture = async (t, options) => {
  const result = await turnFixture(t, stream, options);
  const { ice } = result;
  // The client's connect event can precede the server's connection event.
  if (ice.connections.size === 0) {
    const tcp = ice.listeners.find((item) => item.transport === 'tcp');
    await once(tcp.socket, 'connection', { signal: AbortSignal.timeout(5000) });
  }
  return result;
};

testTransport({ name: 'TCP', connect: stream, isStream: true });

test(
  'TCP pending replay shares a relay and the first response',
  { timeout: 10000 },
  async (t) => {
    const opening = Promise.withResolvers();
    const release = () => opening.resolve();
    const f = await fixture(t, { release });
    const { ice, client, auth, port } = f;
    const started = Promise.withResolvers();
    let binds = 0;
    let received = 0;
    const receive = ice.receive.bind(ice);
    ice.receive = (client, buffer, remote) => {
      received++;
      return receive(client, buffer, remote);
    };
    mockRelay(t, async (allocation, open) => {
      binds++;
      started.resolve();
      await opening.promise;
      return open();
    });
    const transactionId = crypto.randomBytes(12);
    const request = packet('allocate', [TRANSPORT], auth, {
      transactionId,
    });
    client.send(request, port);
    await started.promise;
    client.send(request, port);
    const sameId = packet('allocate', [], auth, { transactionId });
    client.send(sameId, port);
    await delay(30);
    assert.equal(received, 1);
    assert.equal(binds, 1);
    assert.equal(ice.allocations.size, 1);
    opening.resolve();
    const first = await client.next();
    const repeated = await client.next();
    const reused = await client.next();
    expectCode(first, 0, auth.key);
    assert.deepEqual(repeated, first);
    assert.deepEqual(reused, first);
    await assert.rejects(client.next(100), /timeout/);
    assert.equal(binds, 1);
    assert.equal(received, 3);
  },
);

test('TCP fragmented and coalesced padded frames', async (t) => {
  const { auth, client, peer, exchange, allocate } = await fixture(t);
  const challenge = packet('allocate', [TRANSPORT]);
  const cuts = [1, 3, 11, 23, challenge.length];
  let offset = 0;
  for (const end of cuts) {
    client.send(challenge.subarray(offset, end));
    offset = end;
    await delay(10);
  }
  expectCode(await client.next(), 401);
  const relay = await allocate();
  const binding = requestPeer(peer.port, [channelNumber(0x4000)]);
  expectCode(
    await exchange('channelBind', binding.attributes, auth, binding),
    0,
    auth.key,
  );
  const first = packet('refresh', [], auth);
  const second = packet('binding', []);
  const odd = channelPacket(0x4000, Buffer.from('odd'), true);
  odd[7] = 0xff;
  const five = channelPacket(0x4000, Buffer.from('five!'), true);
  const trailing = channelPacket(0x4000, Buffer.from('partial'), true);
  client.send(
    Buffer.concat([first, odd, second, five, trailing.subarray(0, 2)]),
  );
  expectCode(await client.next(), 0, auth.key);
  expectCode(await client.next(), 0);
  assert.equal((await peer.next()).toString(), 'odd');
  assert.equal((await peer.next()).toString(), 'five!');
  await assert.rejects(peer.next(50), /timeout/);
  client.send(trailing.subarray(2, 5));
  await assert.rejects(peer.next(50), /timeout/);
  client.send(trailing.subarray(5));
  assert.equal((await peer.next()).toString(), 'partial');
  const fragments = channelPacket(0x4000, Buffer.from('split'), true);
  client.send(fragments.subarray(0, 1));
  await delay(10);
  client.send(fragments.subarray(1, 4));
  await assert.rejects(peer.next(50), /timeout/);
  client.send(fragments.subarray(4, 6));
  await assert.rejects(peer.next(50), /timeout/);
  client.send(fragments.subarray(6));
  assert.equal((await peer.next()).toString(), 'split');
  peer.send(Buffer.from('odd'), relay.port);
  peer.send(Buffer.from('five!'), relay.port);
  const back = await client.next();
  assert.equal(back.length, 8);
  assert.equal(back.readUInt16BE(2), 3);
  assert.equal(back.subarray(4, 7).toString(), 'odd');
  assert.equal(back[7], 0);
  const reverse = await client.next();
  assert.equal(reverse.length, 12);
  assert.equal(reverse.readUInt16BE(2), 5);
  assert.equal(reverse.subarray(4, 9).toString(), 'five!');
  expectCode(await exchange('binding', [], null), 0);
});

test('TCP required errors and default private policy', async (t) => {
  const { ice, stun, auth, exchange, allocate } = await fixture(t, {
    allowPrivate: false,
  });
  assert.equal(ice.options.allowPrivatePeers, false);
  expectCode(await exchange('refresh', []), 437, auth.key);
  expectCode(await exchange('allocate', []), 400, auth.key);
  const transport = { type: 0x0019, value: Buffer.from([6, 0, 0, 0]) };
  expectCode(await exchange('allocate', [transport]), 442, auth.key);
  const family = { type: 0x0017, value: Buffer.from([2, 0, 0, 0]) };
  expectCode(await exchange('allocate', [TRANSPORT, family]), 440, auth.key);
  const unknown = { type: 0x1234, value: Buffer.alloc(0) };
  const reply = await exchange('allocate', [TRANSPORT, unknown]);
  expectCode(reply, 420, auth.key);
  assert.equal(
    stun.find(stun.decode(reply), 0x000a).value.readUInt16BE(0),
    0x1234,
  );
  const expired = { ...auth, username: '1:expired' };
  expectCode(await exchange('allocate', [TRANSPORT], expired), 401);
  await allocate();
  const invalid = { type: 0x000d, value: Buffer.alloc(3) };
  expectCode(await exchange('refresh', [invalid]), 400, auth.key);
});

test('TCP connection close releases its allocation and relay', async (t) => {
  const { ice, client, allocate } = await fixture(t);
  const relay = await allocate();
  await client.close();
  await waitFor(() => ice.connections.size === 0 && ice.relayPorts.size === 0);
  assert.equal(ice.allocations.size, 0);
  await assertUdpFree(relay.port);
  await ice.close();
  assert.deepEqual(client.errors, []);
});

const serverConnection = (ice) => ice.connections.values().next().value;

const serverSocket = (ice) => serverConnection(ice).stream;

const bindingWorks = async (client) => {
  client.send(packet('binding', []));
  expectCode(await client.next(), 0);
};

test(
  'TCP relay drops whole packets for a client that does not read',
  { timeout: 10000 },
  async (t) => {
    // Only the queue limit may drop here, not the token bucket
    const settings = { relayBitrate: 8e9 };
    const f = await fixture(t, { settings });
    const { ice, client, peer, auth, exchange, allocate } = f;
    await allocate();
    const binding = requestPeer(peer.port, [channelNumber(0x4000)]);
    const bound = await exchange(
      'channelBind',
      binding.attributes,
      auth,
      binding,
    );
    expectCode(bound, 0, auth.key);
    const allocation = ice.allocations.values().next().value;
    const socket = serverSocket(ice);
    client.socket.pause();
    const payload = Buffer.alloc(1000, 7);
    const remote = { address: '127.0.0.1', port: peer.port };
    const count = 20000;
    for (let i = 0; i < count; i++) allocation.fromPeer(payload, remote);
    assert.ok(socket.writableLength > 0);
    assert.ok(socket.writableLength <= 256 * 1024 + 4 + payload.length);
    assert.ok(allocation.dropped > 0);
    const total = allocation.received + allocation.dropped;
    assert.equal(total, count * payload.length);
    client.socket.resume();
    const frames = allocation.received / payload.length;
    for (let i = 0; i < frames; i++) {
      const frame = await client.next();
      assert.equal(frame.length, 4 + payload.length);
      assert.equal(frame.readUInt16BE(0), 0x4000);
      assert.equal(frame.readUInt16BE(2), payload.length);
    }
    assert.equal(socket.writableLength, 0);
    const received = allocation.received;
    allocation.fromPeer(payload, remote);
    assert.equal(allocation.received, received + payload.length);
    assert.equal((await client.next()).length, 4 + payload.length);
  },
);

test('TCP revocation drops what waits for the client', async (t) => {
  const settings = { relayBitrate: 8e9 };
  const f = await fixture(t, { settings });
  const { ice, client, peer, auth, exchange, allocate } = f;
  await allocate();
  const target = requestPeer(peer.port);
  const { attributes } = target;
  const allowed = await exchange('createPermission', attributes, auth, target);
  expectCode(allowed, 0, auth.key);
  const allocation = ice.allocations.values().next().value;
  const socket = serverSocket(ice);
  client.socket.pause();
  const payload = Buffer.alloc(1000, 7);
  const remote = { address: '127.0.0.1', port: peer.port };
  while (allocation.dropped === 0) {
    allocation.fromPeer(payload, remote);
    await nextTurn();
  }
  assert.ok(socket.writableLength > 0);
  // Includes what still waits in the queue
  const written = socket.bytesWritten;
  let delivered = 0;
  client.socket.on('data', (data) => {
    delivered += data.length;
  });
  ice.revoke([{ peer: 'socket-peer', time: Date.now() }]);
  assert.equal(socket.destroyed, true);
  assert.equal(ice.connections.size, 0);
  assert.equal(ice.groups.size, 0);
  client.socket.resume();
  await client.closed;
  assert.ok(delivered < written);
});

const createRequest = () => {
  const type = stun.typeOf(stun.METHODS.binding, 'request');
  const transactionId = crypto.randomBytes(12);
  return stun.encode({ type, transactionId, attributes: [] });
};

const repeat = (buffer, count) => Buffer.concat(new Array(count).fill(buffer));

test(
  'TCP stops answering a client that does not read replies',
  { timeout: 10000 },
  async (t) => {
    const { ice, client } = await fixture(t);
    const connection = serverConnection(ice);
    const limit = 256 * 1024;
    const replySize = 52;
    const count = 5000;
    const receive = ice.receive.bind(ice);
    let peak = 0;
    let early = 0;
    // The kernel can take more of the queue at any time, so the queue is
    // measured with each reply
    ice.receive = (from, buffer, remote) => {
      if (connection.blocked) early++;
      const pending = receive(from, buffer, remote);
      peak = Math.max(peak, connection.stream.writableLength);
      return pending;
    };
    let replied = 0;
    client.socket.on('data', (data) => {
      replied += data.length;
    });
    client.socket.pause();
    const chunk = repeat(createRequest(), count);
    const isFull = () => peak > limit;
    let sent = 0;
    while (!isFull()) {
      if (client.socket.writableLength === 0) {
        client.socket.write(chunk);
        sent++;
      }
      await nextTurn();
    }
    client.socket.resume();
    await waitFor(() => replied === sent * count * replySize);
    assert.equal(early, 0);
    assert.ok(peak <= limit + replySize);
    assert.equal(connection.blocked, null);
  },
);

test(
  'TCP does not read ahead of a pending request or past the close',
  { timeout: 10000 },
  async (t) => {
    const opening = Promise.withResolvers();
    const release = () => opening.resolve();
    const { ice, client, auth } = await fixture(t, { release });
    const connection = serverConnection(ice);
    const started = holdRelay(t, opening);
    const receive = ice.receive.bind(ice);
    let received = 0;
    ice.receive = (from, buffer, remote) => {
      received++;
      return receive(from, buffer, remote);
    };
    const flood = repeat(createRequest(), 50000);
    const allocate = packet('allocate', [TRANSPORT], auth);
    client.send(Buffer.concat([allocate, flood]));
    for (let i = 0; i < 16; i++) client.send(flood);
    await started;
    for (let i = 0; i < 50; i++) await nextTurn();
    assert.equal(received, 1);
    const { readableLength } = connection.stream;
    assert.ok(readableLength + connection.input.length <= 256 * 1024);
    connection.close();
    opening.resolve();
    await connection.closed;
    await waitFor(() => ice.relayPorts.size === 0);
    assert.equal(received, 1);
    assert.equal(ice.allocations.size, 0);
    assert.equal(ice.groups.size, 0);
  },
);

test('TCP takes the largest frame in small parts', async (t) => {
  const { client } = await fixture(t);
  const value = Buffer.alloc(65000);
  const large = packet('binding', [{ type: 0xaaaa, value }]);
  for (let offset = 0; offset < large.length; offset += 1000) {
    client.send(large.subarray(offset, offset + 1000));
    await nextTurn();
  }
  expectCode(await client.next(), 0);
  await bindingWorks(client);
});

test('TCP deadline is renewed only by an accepted sign-in', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const { ice, auth, exchange } = await fixture(t);
  const socket = serverSocket(ice);
  t.mock.timers.tick(9000);
  expectCode(await exchange('refresh', []), 437, auth.key);
  t.mock.timers.tick(9000);
  assert.equal(socket.destroyed, false);
  expectCode(await exchange('binding', [], null), 0);
  expectCode(await exchange('allocate', [TRANSPORT], null), 401);
  const stale = { ...auth, nonce: 'invalid' };
  expectCode(await exchange('allocate', [TRANSPORT], stale), 438, auth.key);
  t.mock.timers.tick(1000);
  assert.equal(socket.destroyed, true);
});

test('TCP allocated connections leave the address limit', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const settings = { connectionsPerAddress: 1 };
  const f = await fixture(t, { settings });
  const { ice, auth, exchange, allocate } = f;
  const socket = serverSocket(ice);
  await allocate();
  assert.equal(ice.groups.size, 0);
  expectCode(await exchange('refresh', []), 0, auth.key);
  t.mock.timers.tick(30000);
  assert.equal(socket.destroyed, false);
  const second = await stream(t, ice.ports.tcp);
  await bindingWorks(second);
  const third = await stream(t, ice.ports.tcp);
  await third.closed;
  assert.equal(ice.connections.size, 2);
  const zero = { type: 0x000d, value: Buffer.alloc(4) };
  expectCode(await exchange('refresh', [zero]), 0, auth.key);
  assert.equal(ice.groups.get('127.0.0.1'), 2);
  t.mock.timers.tick(10000);
  assert.equal(socket.destroyed, true);
  await second.closed;
});

test(
  'TCP frame of unknown kind closes the connection',
  { timeout: 10000 },
  async (t) => {
    const { ice, client, allocate } = await fixture(t);
    await allocate();
    client.send(Buffer.from([0xff, 0, 0, 0]));
    await client.closed;
    await waitFor(
      () => ice.connections.size === 0 && ice.relayPorts.size === 0,
    );
    assert.equal(ice.allocations.size, 0);
  },
);

test('TCP connections are limited per address and in total', async (t) => {
  const listen = async (options) => {
    const { ice } = loadIce({ port: 0, listen: '127.0.0.1', ...options });
    t.after(() => ice.close());
    await ice.listen();
    return ice;
  };
  const perAddress = await listen({ connectionsPerAddress: 2 });
  const first = await stream(t, perAddress.ports.tcp);
  const second = await stream(t, perAddress.ports.tcp);
  const third = await stream(t, perAddress.ports.tcp);
  await third.closed;
  assert.equal(perAddress.connections.size, 2);
  await first.close();
  await waitFor(() => perAddress.connections.size === 1);
  const fourth = await stream(t, perAddress.ports.tcp);
  for (const client of [second, fourth]) await bindingWorks(client);
  const total = await listen({ maxConnections: 2 });
  assert.equal(total.options.connectionsPerAddress, 32);
  const fifth = await stream(t, total.ports.tcp);
  const sixth = await stream(t, total.ports.tcp);
  const seventh = await stream(t, total.ports.tcp);
  await seventh.closed;
  assert.equal(total.connections.size, 2);
  for (const client of [fifth, sixth]) await bindingWorks(client);
  for (const ice of [perAddress, total]) {
    await ice.close();
    assert.equal(ice.connections.size, 0);
    assert.equal(ice.groups.size, 0);
  }
});

test(
  'TCP disconnected pending allocation stays owned until relay close',
  { timeout: 10000 },
  async (t) => {
    const opening = Promise.withResolvers();
    const release = () => opening.resolve();
    const { ice, client, auth, port } = await fixture(t, { release });
    const started = holdRelay(t, opening);
    client.send(packet('allocate', [TRANSPORT], auth), port);
    await started;
    const allocation = ice.allocations.values().next().value;
    const relayPort = allocation.port;
    await client.close();
    await waitFor(() => ice.connections.size === 0);
    assert.equal(ice.allocations.size, 0);
    assert.equal(ice.closingAllocations.size, 1);
    let finished = false;
    const closing = ice.close();
    const observed = async () => {
      await closing;
      finished = true;
    };
    const completion = observed();
    await delay(20);
    assert.equal(finished, false);
    opening.resolve();
    await completion;
    assert.equal(ice.relayPorts.size, 0);
    await assertUdpFree(relayPort);
  },
);

test(
  'TLS verified certificate Allocate and padded ChannelData round trip',
  { timeout: 10000 },
  async (t) => {
    const reserved = await reserveTcp(t);
    const range = await reserveRange(t, 2);
    const { ice, stun, logs } = loadIce({
      ...turnOptions(),
      port: 0,
      listen: '127.0.0.1',
      tlsPort: reserved.port,
      tls: {
        key: path.relative(process.cwd(), TLS_PATHS.key),
        cert: path.relative(process.cwd(), TLS_PATHS.cert),
      },
      relayPorts: range.range,
    });
    t.after(() => ice.close());
    await reserved.release();
    await ice.listen();
    assert.equal(ice.ports.tls, reserved.port);
    assert.equal(ice.ports.udp, ice.ports.tcp);
    await range.release();
    const ca = await fs.readFile(TLS_PATHS.cert);
    const tlsOptions = { ca, servername: 'localhost' };
    const client = await stream(t, ice.ports.tls, tlsOptions);
    assert.equal(client.socket.authorized, true);
    const peer = await openUdp(t);
    const auth = clientAuth(ice, 'tls-peer', client.port);
    client.send(packet('allocate', [TRANSPORT], null));
    const challenge = stun.decode(await client.next());
    auth.nonce = stun.find(challenge, 0x0015).value.toString();
    client.send(packet('allocate', [TRANSPORT], auth));
    const success = await client.next();
    const relay = assertAllocated(success, auth.key);
    assert.equal(ice.groups.size, 0);
    const binding = requestPeer(peer.port, [channelNumber(0x4000)]);
    client.send(packet('channelBind', binding.attributes, auth, binding));
    expectCode(await client.next(), 0, auth.key);
    client.send(channelPacket(0x4000, Buffer.from('odd'), true));
    assert.equal((await peer.next()).toString(), 'odd');
    peer.send(Buffer.from('five!'), relay.port);
    const frame = await client.next();
    assert.equal(frame.readUInt16BE(0), 0x4000);
    assert.equal(frame.readUInt16BE(2), 5);
    assert.equal(frame.length, 12);
    assert.equal(frame.subarray(4, 9).toString(), 'five!');
    assert.deepEqual(frame.subarray(9), Buffer.alloc(3));
    assert.equal(ice.stats().sent, 3);
    assert.equal(ice.stats().received, 5);
    assert.ok(logs.some((line) => line.includes('client=tls relay=udp:')));
    await client.close();
    await waitFor(
      () => ice.relayPorts.size === 0 && ice.connections.size === 0,
    );
    assert.equal(ice.allocations.size, 0);
    await ice.close();
    await assertUdpFree(relay.port);
    const listener = await listenTcp(reserved.port);
    await closeSocket(listener);
  },
);

test(
  'TLS paths are read at listen and load failures close prior listeners',
  { timeout: 10000 },
  async (t) => {
    const cases = [
      null,
      { key: TLS_PATHS.key },
      { cert: TLS_PATHS.cert },
      { key: 'test/fixtures/missing-key.pem', cert: TLS_PATHS.cert },
      { key: TLS_PATHS.key, cert: 'test/fixtures/missing-cert.pem' },
      { key: TLS_PATHS.cert, cert: TLS_PATHS.cert },
    ];
    for (const paths of cases) {
      const reserved = await reserveTcp(t);
      await reserved.release();
      const { ice } = loadIce({
        port: 0,
        listen: '127.0.0.1',
        tlsPort: reserved.port,
        tls: paths,
      });
      t.after(() => ice.close());
      assert.equal(ice.listeners.length, 0);
      let port = 0;
      const bindTcp = ice.bindTcp.bind(ice);
      ice.bindTcp = async (effectivePort) => {
        port = effectivePort;
        await bindTcp(effectivePort);
      };
      await assert.rejects(ice.listen());
      assert.ok(port > 0);
      assert.deepEqual(ice.ports, { udp: 0, tcp: 0, tls: 0 });
      assert.equal(ice.listeners.length, 0);
      assert.equal(ice.connections.size, 0);
      await ice.close();
      const replacement = loadIce({ port, listen: ice.options.listen }).ice;
      t.after(() => replacement.close());
      await replacement.listen();
      await replacement.close();
    }
    const { ice } = loadIce({ port: 0, tlsPort: 0, tls: cases[3] });
    t.after(() => ice.close());
    await ice.listen();
    assert.equal(ice.ports.tls, 0);
  },
);

test(
  'TLS bind failure waits for pending relay and connection cleanup',
  { timeout: 10000 },
  async (t) => {
    const occupied = await reserveTcp(t);
    const reservations = await reserveRange(t, 2);
    const { ice } = loadIce({
      ...turnOptions(),
      port: 0,
      listen: '127.0.0.1',
      tlsPort: occupied.port,
      tls: TLS_PATHS,
      relayPorts: reservations.range,
    });
    const binding = Promise.withResolvers();
    const failBind = Promise.withResolvers();
    const opening = Promise.withResolvers();
    t.after(async () => {
      failBind.resolve();
      opening.resolve();
      await ice.close();
    });
    const bindTls = ice.bindTls.bind(ice);
    ice.bindTls = async (port) => {
      binding.resolve();
      await failBind.promise;
      return bindTls(port);
    };
    const started = holdRelay(t, opening);
    const rejected = assert.rejects(ice.listen(), { code: 'EADDRINUSE' });
    await binding.promise;
    const port = ice.ports.tcp;
    const client = await stream(t, port);
    await reservations.release();
    const auth = clientAuth(ice, 'pending-tls-bind', client.port);
    client.send(packet('allocate', [TRANSPORT], auth));
    await started;
    const allocation = ice.allocations.values().next().value;
    const relayPort = allocation.port;
    failBind.resolve();
    await waitFor(() => ice.isClosing);
    assert.equal(ice.closingAllocations.size, 1);
    opening.resolve();
    await rejected;
    await ice.close();
    await client.closed;
    assert.equal(ice.allocations.size, 0);
    assert.equal(ice.relayPorts.size, 0);
    assert.equal(ice.connections.size, 0);
    await assertUdpFree(relayPort);
    const replacement = loadIce({ port, listen: ice.options.listen }).ice;
    t.after(() => replacement.close());
    await replacement.listen();
    await replacement.close();
  },
);

const handshakeTitle =
  'TLS shutdown owns clients before their handshake completes';

test(handshakeTitle, async (t) => {
  const reserved = await reserveTcp(t);
  await reserved.release();
  const { ice } = loadIce({
    port: 0,
    listen: '127.0.0.1',
    tlsPort: reserved.port,
    tls: TLS_PATHS,
  });
  t.after(() => ice.close());
  await ice.listen();
  const client = await stream(t, ice.ports.tls);
  await waitFor(() => ice.connections.size === 1);
  const closing = ice.close();
  assert.equal(ice.close(), closing);
  await closing;
  await client.closed;
  assert.equal(ice.connections.size, 0);
  const replacement = loadIce({
    port: 0,
    listen: '127.0.0.1',
    tlsPort: reserved.port,
    tls: TLS_PATHS,
  }).ice;
  t.after(() => replacement.close());
  await replacement.listen();
  await replacement.close();
});

test('TLS handshake has a fixed deadline', { timeout: 10000 }, async (t) => {
  const createServer = tls.createServer;
  const deadlines = [];
  t.mock.method(tls, 'createServer', (options) => {
    deadlines.push(options.handshakeTimeout);
    return createServer({ ...options, handshakeTimeout: 100 });
  });
  const reserved = await reserveTcp(t);
  await reserved.release();
  const { ice } = loadIce({
    port: 0,
    listen: '127.0.0.1',
    tlsPort: reserved.port,
    tls: TLS_PATHS,
  });
  t.after(() => ice.close());
  await ice.listen();
  assert.deepEqual(deadlines, [5000]);
  const client = await stream(t, ice.ports.tls);
  // Bytes of an unfinished handshake do not move the deadline
  const trickle = setInterval(() => client.send(Buffer.from([22])), 20);
  t.after(() => clearInterval(trickle));
  await client.closed;
  clearInterval(trickle);
  await waitFor(() => ice.connections.size === 0);
  assert.equal(ice.groups.size, 0);
});
