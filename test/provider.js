'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs/promises');
const net = require('node:net');
const path = require('node:path');
const { test } = require('node:test');
const tls = require('node:tls');

const { protocols, stun } = require('../metaice.js');
const { relaySlice, start } = require('../lib/service.js');
const { closeSocket } = require('../lib/sockets.js');
const helpers = require('./turn-helpers.js');

const { loadIce, turnOptions, clientAuth, packet, codeOf } = helpers;
const { expectCode, assertAllocated, peerAttribute, TRANSPORT } = helpers;
const { channelNumber, channelPacket, createLogger } = helpers;
const { reservePort, reserveRange, assertUdpFree, waitUdpFree } = helpers;
const { openUdp, openFrames } = helpers;

const SLICE_ERROR = 'Invalid relay thread or port range';
const TLS_KEY = path.join(__dirname, 'fixtures/turn-key.pem');
const TLS_CERT = path.join(__dirname, 'fixtures/turn-cert.pem');
const TCP = {
  connect: net.connect,
  connected: 'connect',
  accepted: 'connection',
};
const TLS = {
  connect: tls.connect,
  connected: 'secureConnect',
  accepted: 'secureConnection',
};

const threadContext = (logs, index, count, protocols) => {
  const console = createLogger(logs);
  const mode = 'test';
  const thread = { group: 'ice', index, count };
  return { console, mode, thread, protocols };
};

const providerOptions = (relayPorts, extra = {}) => ({
  ...turnOptions(),
  listen: '127.0.0.1',
  port: 0,
  relayPorts,
  ...extra,
});

const authFor = (options, peer, port) => {
  const { ice } = loadIce(options);
  return clientAuth(ice, peer, port);
};

const datagramLink = (handle, client, impress) => {
  const remote = client.socket.address();
  const deliver = (buffer) => handle.datagram(buffer, remote, impress.socket);
  return { deliver, next: client.next };
};

const connectionInfo = (socket, tlsOn) => {
  const port = socket.localPort;
  const transport = 'tcp';
  const tls = tlsOn;
  const servername = socket.servername ?? '';
  const alpn = socket.alpnProtocol ?? '';
  const address = socket.remoteAddress;
  const family = socket.remoteFamily;
  const remote = { address, port: socket.remotePort, family };
  return { port, transport, tls, servername, alpn, remote };
};

const openPair = async (t, listener, protocol) => {
  const { connect, connected, accepted } = protocol;
  const ready = once(listener, 'listening');
  listener.listen(0, '127.0.0.1');
  await ready;
  const { promise, resolve } = Promise.withResolvers();
  listener.once(accepted, (socket) => {
    socket.pause();
    resolve(socket);
  });
  const client = connect({
    port: listener.address().port,
    host: '127.0.0.1',
    rejectUnauthorized: false,
  });
  let server = null;
  t.after(() => {
    client.destroy();
    if (server) server.destroy();
    listener.close();
  });
  client.setNoDelay(true);
  const opened = once(client, connected);
  server = await promise;
  await opened;
  const next = openFrames(client);
  return { client, accepted: server, next, port: client.localPort };
};

const openTcp = (t) => openPair(t, net.createServer(), TCP);

const openTls = async (t) => {
  const key = await fs.readFile(TLS_KEY);
  const cert = await fs.readFile(TLS_CERT);
  const listener = tls.createServer({ key, cert });
  return openPair(t, listener, TLS);
};

const assertHandler = (handle) => {
  const names = ['connection', 'datagram', 'revoke', 'stop'];
  assert.deepEqual(Object.keys(handle), names);
};

const assertNoListen = (logs) => {
  const listed = logs.some((entry) => entry && typeof entry.tcp === 'number');
  assert.equal(listed, false);
};

const sendRequest = (link, method, attributes, auth, options) => {
  const reply = link.next();
  link.deliver(packet(method, attributes, auth, options));
  return reply;
};

const assertBinding = (buffer, port) => {
  const message = stun.decode(buffer);
  assert.equal(message.kind, 'success');
  assert.equal(message.method, stun.METHODS.binding);
  assert.equal(stun.verifyFingerprint(buffer, message), true);
  const value = stun.find(message, stun.ATTRIBUTES.xorMappedAddress).value;
  const mapped = stun.readAddress(value, message.transactionId);
  assert.equal(mapped.address, '127.0.0.1');
  assert.equal(mapped.port, port);
};

const proveTurn = async (link) => {
  const binding = await sendRequest(link, 'binding', [], null);
  assertBinding(binding, link.localPort);
  const challenge = await sendRequest(link, 'allocate', [TRANSPORT], null);
  assert.equal(codeOf(challenge), 401);
  const nonce = stun.find(stun.decode(challenge), 0x0015).value.toString();
  const identity = { ...link.auth, nonce };
  const success = await sendRequest(link, 'allocate', [TRANSPORT], identity);
  const relay = assertAllocated(success, link.auth.key);
  assert.equal(relay.address, '127.0.0.1');
  const transactionId = crypto.randomBytes(12);
  const peer = peerAttribute(transactionId, link.peer.port);
  const attributes = [channelNumber(0x4000), peer];
  const bound = await sendRequest(link, 'channelBind', attributes, identity, {
    transactionId,
  });
  expectCode(bound, 0, identity.key);
  const outbound = link.peer.next();
  link.deliver(channelPacket(0x4000, Buffer.from('odd'), true));
  assert.equal((await outbound).toString(), 'odd');
  const inbound = link.next();
  link.peer.send(Buffer.from('five!'), relay.port);
  const frame = await inbound;
  assert.equal(frame.readUInt16BE(0), 0x4000);
  assert.equal(frame.readUInt16BE(2), 5);
  assert.equal(frame.subarray(4, 9).toString(), 'five!');
  if (link.padded) {
    assert.equal(frame.length, 12);
    assert.deepEqual(frame.subarray(9), Buffer.alloc(3));
  }
  const label = `client=${link.label}`;
  const logged = link.logs.some((line) => {
    if (typeof line !== 'string') return false;
    return line.includes(label);
  });
  assert.equal(logged, true);
  assertNoListen(link.logs);
  return relay;
};

test('protocols match package.json', () => {
  const pkg = require('../package.json');
  assert.deepEqual(pkg.metarhia.protocols, protocols);
  assert.deepEqual(protocols, ['stun.turn', 'stun.nat-discovery']);
});

test('relay slices follow index and count', () => {
  const range = [49160, 49359];
  const left = relaySlice(range, 0, 2);
  const right = relaySlice(range, 1, 2);
  const first = relaySlice(range, 0, 3);
  const middle = relaySlice(range, 1, 3);
  const last = relaySlice(range, 2, 3);
  const low = relaySlice([1000, 1004], 0, 2);
  const high = relaySlice([1000, 1004], 1, 2);
  assert.deepEqual(left, [49160, 49259]);
  assert.deepEqual(right, [49260, 49359]);
  assert.deepEqual(relaySlice(undefined, 0, 2), left);
  assert.deepEqual(relaySlice(undefined, 1, 2), right);
  assert.deepEqual(first, [49160, 49226]);
  assert.deepEqual(middle, [49227, 49293]);
  assert.deepEqual(last, [49294, 49359]);
  assert.equal(first[1] - first[0] + 1, 67);
  assert.equal(last[1] - last[0] + 1, 66);
  assert.deepEqual(low, [1000, 1002]);
  assert.deepEqual(high, [1003, 1004]);
  assert.throws(() => relaySlice(range, 0, 201), { message: SLICE_ERROR });
  assert.throws(() => relaySlice(range, -1, 2), { message: SLICE_ERROR });
  assert.throws(() => relaySlice(range, 2, 2), { message: SLICE_ERROR });
  assert.throws(() => relaySlice([1000, 1004], 0, 0), { message: SLICE_ERROR });
});

test('relay slices require a valid range before splitting it', () => {
  assert.deepEqual(relaySlice([1, 1], 0, 1), [1, 1]);
  assert.throws(() => relaySlice([0, 0], 0, 1), /relayPorts/);
  assert.throws(() => relaySlice([0, 3], 1, 2), /relayPorts/);
  assert.throws(() => relaySlice([1, 65536], 0, 2), /relayPorts/);
  assert.throws(() => relaySlice([1, 2.5], 0, 1), /relayPorts/);
});

test('provider refuses a thread count above the relay range', async () => {
  const relayPorts = [49160, 49359];
  const options = { relayPorts, secret: 'kept' };
  const context = (index, count) => ({
    thread: { group: 'ice', index, count },
  });
  await assert.rejects(start(options, context(0, 201)), {
    message: SLICE_ERROR,
  });
  await assert.rejects(start(options, context(2, 2)), { message: SLICE_ERROR });
  await assert.rejects(start(options, context(0, 0)), { message: SLICE_ERROR });
  await assert.rejects(start(options, context(-1, 1)), {
    message: SLICE_ERROR,
  });
  await assert.rejects(start({}, context(0, 201)), { message: SLICE_ERROR });
  await assert.rejects(start(options, { thread: 1 }), { message: SLICE_ERROR });
  assert.equal(options.secret, 'kept');
  assert.deepEqual(options.relayPorts, [49160, 49359]);
  assert.equal(options.relayPorts, relayPorts);
});

test(
  'TCP provider answers buffered Binding, Allocate, and ChannelData',
  { timeout: 10000 },
  async (t) => {
    const reserved = await reserveRange(t, 2);
    const logs = [];
    const options = providerOptions(reserved.range);
    const handle = await start(options, threadContext(logs, 0, 1));
    t.after(() => handle.stop());
    assertHandler(handle);
    const pair = await openTcp(t);
    const peer = await openUdp(t);
    await reserved.release();
    const request = packet('binding', [], null);
    const readable = once(pair.accepted, 'readable');
    pair.client.write(request);
    await readable;
    assert.ok(pair.accepted.readableLength > 0);
    const early = pair.next();
    handle.connection(pair.accepted, connectionInfo(pair.accepted, false));
    assertBinding(await early, pair.port);
    const link = {
      deliver: (buffer) => pair.client.write(buffer),
      next: pair.next,
      localPort: pair.port,
      auth: authFor(options, 'tcp-peer', pair.port),
      peer,
      logs,
      label: 'tcp',
      padded: true,
    };
    const relay = await proveTurn(link);
    assert.equal(relay.port, reserved.range[0]);
  },
);

test(
  'TLS provider answers Binding, Allocate, and ChannelData',
  { timeout: 10000 },
  async (t) => {
    const reserved = await reserveRange(t, 2);
    const logs = [];
    const options = providerOptions(reserved.range);
    const handle = await start(options, threadContext(logs, 0, 1));
    t.after(() => handle.stop());
    assertHandler(handle);
    const pair = await openTls(t);
    const peer = await openUdp(t);
    await reserved.release();
    handle.connection(pair.accepted, connectionInfo(pair.accepted, true));
    const link = {
      deliver: (buffer) => pair.client.write(buffer),
      next: pair.next,
      localPort: pair.port,
      auth: authFor(options, 'tls-peer', pair.port),
      peer,
      logs,
      label: 'tls',
      padded: true,
    };
    const relay = await proveTurn(link);
    assert.equal(relay.port, reserved.range[0]);
  },
);

test(
  'UDP provider answers Binding, Allocate, and ChannelData',
  { timeout: 10000 },
  async (t) => {
    const reserved = await reserveRange(t, 2);
    const logs = [];
    const enabled = ['stun.turn', 'stun.nat-discovery'];
    const options = providerOptions(reserved.range);
    const handle = await start(options, threadContext(logs, 0, 1, enabled));
    t.after(() => handle.stop());
    assertHandler(handle);
    const impress = await openUdp(t);
    const client = await openUdp(t);
    const peer = await openUdp(t);
    await reserved.release();
    const { address, port } = client.socket.address();
    const remote = { address, port };
    const link = {
      deliver: (buffer) => handle.datagram(buffer, remote, impress.socket),
      next: client.next,
      localPort: client.port,
      auth: authFor(options, 'udp-peer', client.port),
      peer,
      logs,
      label: 'udp',
      padded: false,
    };
    const relay = await proveTurn(link);
    assert.equal(relay.port, reserved.range[0]);
    assert.equal(remote.family, undefined);
  },
);

test(
  'provider relay ports are sliced across threads',
  { timeout: 15000 },
  async (t) => {
    const halves = await reserveRange(t, 200, 100);
    const leftSocket = halves.sockets[0];
    const rightSocket = halves.sockets[1];
    const logs = [];
    const options = providerOptions(halves.range);
    const secret = options.secret;
    const left = await start(options, threadContext(logs, 0, 2));
    t.after(() => left.stop());
    assertHandler(left);
    const impress = await openUdp(t);
    const client = await openUdp(t);
    await closeSocket(leftSocket);
    const link = datagramLink(left, client, impress);
    const auth = authFor(options, 'slice-peer', client.port);
    const success = await sendRequest(link, 'allocate', [TRANSPORT], auth);
    const relay = assertAllocated(success, auth.key);
    assert.equal(relay.port, halves.range[0]);
    assert.deepEqual(relaySlice(halves.range, 0, 2), [
      halves.range[0],
      halves.range[0] + 99,
    ]);
    await left.stop();
    const rightLogs = [];
    const right = await start(options, threadContext(rightLogs, 1, 2));
    t.after(() => right.stop());
    const other = await openUdp(t);
    await closeSocket(rightSocket);
    const rightLink = datagramLink(right, other, impress);
    const own = authFor(options, 'slice-peer', other.port);
    const opened = await sendRequest(rightLink, 'allocate', [TRANSPORT], own);
    const second = assertAllocated(opened, own.key);
    assert.equal(second.port, halves.range[0] + 100);
    assert.deepEqual(relaySlice(halves.range, 1, 2), [
      halves.range[0] + 100,
      halves.range[0] + 199,
    ]);
    assert.equal(options.secret, secret);
    assert.deepEqual(options.relayPorts, halves.range);
    await right.stop();

    const uneven = await reserveRange(t, 5);
    const unevenOptions = providerOptions(uneven.range);
    // Bind clients while the relay ports are still reserved.
    const lowClients = [];
    for (let i = 0; i < 3; i++) lowClients.push(await openUdp(t));
    const overflow = await openUdp(t);
    const highClient = await openUdp(t);
    await uneven.release();
    const lowLogs = [];
    const low = await start(unevenOptions, threadContext(lowLogs, 0, 2));
    t.after(() => low.stop());
    const ports = [];
    for (const endpoint of lowClients) {
      const lowLink = datagramLink(low, endpoint, impress);
      const lowAuth = authFor(unevenOptions, 'extra-peer', endpoint.port);
      const reply = await sendRequest(
        lowLink,
        'allocate',
        [TRANSPORT],
        lowAuth,
      );
      const allocated = assertAllocated(reply, lowAuth.key);
      ports.push(allocated.port);
    }
    assert.deepEqual(ports, [
      uneven.range[0],
      uneven.range[0] + 1,
      uneven.range[0] + 2,
    ]);
    const overflowLink = datagramLink(low, overflow, impress);
    const denied = await sendRequest(
      overflowLink,
      'allocate',
      [TRANSPORT],
      authFor(unevenOptions, 'extra-peer', overflow.port),
    );
    assert.equal(codeOf(denied), 508);
    await low.stop();
    const highLogs = [];
    const high = await start(unevenOptions, threadContext(highLogs, 1, 2));
    t.after(() => high.stop());
    const highLink = datagramLink(high, highClient, impress);
    const highAuth = authFor(unevenOptions, 'high-peer', highClient.port);
    const highReply = await sendRequest(
      highLink,
      'allocate',
      [TRANSPORT],
      highAuth,
    );
    const highRelay = assertAllocated(highReply, highAuth.key);
    assert.equal(highRelay.port, uneven.range[0] + 3);
    await high.stop();
  },
);

test(
  'each thread takes the same revocations, also at its start',
  { timeout: 10000 },
  async (t) => {
    const reserved = await reserveRange(t, 2);
    const options = providerOptions(reserved.range);
    const impress = await openUdp(t);
    const threads = [];
    for (let index = 0; index < 2; index++) {
      const handle = await start(options, threadContext([], index, 2));
      t.after(() => handle.stop());
      const client = await openUdp(t);
      const link = datagramLink(handle, client, impress);
      const auth = authFor(options, 'ada', client.port);
      threads.push({ handle, client, link, auth });
    }
    await reserved.release();
    for (const { link, auth } of threads) {
      const reply = await sendRequest(link, 'allocate', [TRANSPORT], auth);
      assertAllocated(reply, auth.key);
    }
    const revocations = [{ peer: 'ada', time: Date.now() }];
    for (const { handle } of threads) handle.revoke(revocations);
    for (const port of reserved.range) await waitUdpFree(port);
    for (const { link, auth } of threads) {
      const reply = await sendRequest(link, 'refresh', [], auth);
      assert.equal(codeOf(reply), 401);
    }
    await threads[0].handle.stop();
    const restarted = await start(options, threadContext([], 0, 2));
    t.after(() => restarted.stop());
    restarted.revoke(revocations);
    const { client, auth } = threads[0];
    const link = datagramLink(restarted, client, impress);
    const reply = await sendRequest(link, 'allocate', [TRANSPORT], auth);
    assert.equal(codeOf(reply), 401);
  },
);

test(
  'protocols without stun.turn answer Binding only',
  { timeout: 10000 },
  async (t) => {
    const reserved = await reserveRange(t, 1);
    const logs = [];
    const options = providerOptions(reserved.range);
    const secret = options.secret;
    const handle = await start(
      options,
      threadContext(logs, 0, 1, ['stun.nat-discovery']),
    );
    t.after(() => handle.stop());
    assertHandler(handle);
    await reserved.release();
    handle.revoke([{ peer: 'ada', time: Date.now() }]);
    const pair = await openTcp(t);
    handle.connection(pair.accepted, connectionInfo(pair.accepted, false));
    const link = {
      deliver: (buffer) => pair.client.write(buffer),
      next: pair.next,
      localPort: pair.port,
    };
    const binding = await sendRequest(link, 'binding', [], null);
    assertBinding(binding, pair.port);
    const allocate = packet('allocate', [TRANSPORT], null);
    const pending = pair.next(200);
    pair.client.write(allocate);
    await assert.rejects(pending, /stream response timeout/);
    assert.equal(options.secret, secret);
    assertNoListen(logs);
    await handle.stop();
    await handle.stop();
  },
);

test(
  'provider refuses connections over the limit per address',
  { timeout: 10000 },
  async (t) => {
    const reserved = await reserveRange(t, 1);
    const extra = { connectionsPerAddress: 1 };
    const options = providerOptions(reserved.range, extra);
    const handle = await start(options, threadContext([], 0, 1));
    t.after(() => handle.stop());
    await reserved.release();
    const admitted = await openTcp(t);
    const refused = await openTcp(t);
    const first = connectionInfo(admitted.accepted, false);
    handle.connection(admitted.accepted, first);
    const closed = once(refused.client, 'close');
    const second = connectionInfo(refused.accepted, false);
    handle.connection(refused.accepted, second);
    await closed;
    const link = {
      deliver: (buffer) => admitted.client.write(buffer),
      next: admitted.next,
      localPort: admitted.port,
    };
    const binding = await sendRequest(link, 'binding', [], null);
    assertBinding(binding, admitted.port);
    await handle.stop();
  },
);

test(
  'stop closes relays and a second stop is safe',
  { timeout: 10000 },
  async (t) => {
    const reserved = await reserveRange(t, 1);
    const logs = [];
    const options = providerOptions(reserved.range);
    const handle = await start(options, threadContext(logs, 0, 1));
    t.after(() => handle.stop());
    const impress = await openUdp(t);
    const client = await openUdp(t);
    await reserved.release();
    const link = datagramLink(handle, client, impress);
    const auth = authFor(options, 'stop-peer', client.port);
    const success = await sendRequest(link, 'allocate', [TRANSPORT], auth);
    const relay = assertAllocated(success, auth.key);
    const pair = await openTcp(t);
    handle.connection(pair.accepted, connectionInfo(pair.accepted, false));
    const acceptedClosed = once(pair.accepted, 'close');
    await assert.rejects(reservePort(relay.port), { code: 'EADDRINUSE' });
    const impressPort = impress.socket.address().port;
    await handle.stop();
    const again = handle.stop();
    assert.equal(typeof again.then, 'function');
    await again;
    await acceptedClosed;
    await assertUdpFree(relay.port);
    assert.equal(impress.socket.address().port, impressPort);
  },
);

test(
  'stop does not wait for a socket closed before connection',
  { timeout: 5000 },
  async (t) => {
    const handle = await start({ secret: '' }, threadContext([], 0, 1));
    const pair = await openTcp(t);
    const info = connectionInfo(pair.accepted, false);
    const closed = once(pair.accepted, 'close');
    pair.accepted.destroy();
    await closed;
    handle.connection(pair.accepted, info);
    await handle.stop();
    const late = await openTcp(t);
    handle.connection(late.accepted, connectionInfo(late.accepted, false));
    assert.equal(late.accepted.destroyed, true);
  },
);

test(
  'provider sweep closes an expired relay',
  { timeout: 10000 },
  async (t) => {
    const reserved = await reserveRange(t, 1);
    const logs = [];
    const options = providerOptions(reserved.range, {
      allocationLifetime: [1, 1],
    });
    const handle = await start(options, threadContext(logs, 0, 1));
    t.after(() => handle.stop());
    const impress = await openUdp(t);
    const client = await openUdp(t);
    await reserved.release();
    const link = datagramLink(handle, client, impress);
    const auth = authFor(options, 'sweep-peer', client.port);
    const success = await sendRequest(link, 'allocate', [TRANSPORT], auth);
    const relay = assertAllocated(success, auth.key);
    await assert.rejects(reservePort(relay.port), { code: 'EADDRINUSE' });
    await waitUdpFree(relay.port);
    await handle.stop();
  },
);
