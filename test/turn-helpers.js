'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const { once } = require('node:events');
const net = require('node:net');
const { setTimeout: delay } = require('node:timers/promises');

const { IceServer, stun, credentials } = require('../metaice.js');
const { Allocation } = require('../lib/allocation.js');
const { createNonce } = require('../lib/credentials.js');
const { closeSocket } = require('../lib/sockets.js');

const { ATTRIBUTES } = stun;
const TRANSPORT = {
  type: ATTRIBUTES.requestedTransport,
  value: Buffer.from([17, 0, 0, 0]),
};
const EXIT_MS = 5000;

const createLogger = (logs) => ({
  log: (value) => logs.push(value),
  info: (value) => logs.push(value),
  warn: (value) => logs.push(value),
  debug: (value) => logs.push(value),
  error: (value) => logs.push(value),
});

const loadIce = (options = {}) => {
  const logs = [];
  const logger = createLogger(logs);
  const ice = new IceServer({ ...options, console: logger });
  return { ice, stun, config: ice.options, logs };
};

const turnOptions = (allowPrivatePeers = true) => {
  const secret = crypto.randomBytes(32).toString('hex');
  const publicAddress = '127.0.0.1';
  return { secret, allowPrivatePeers, publicAddress };
};

// A nonce is valid for one client address and port
const clientAuth = (ice, peer, port, address = '127.0.0.1') => {
  const identity = credentials({ ...ice.options, peer });
  const { realm, secret } = ice.options;
  const key = stun.longTermKey(identity.username, realm, identity.credential);
  return {
    username: identity.username,
    realm,
    nonce: createNonce(secret, { address, port }),
    key,
  };
};

const packet = (method, attributes, auth = null, options = {}) => {
  const transactionId = options.transactionId ?? crypto.randomBytes(12);
  const values = attributes.slice();
  if (auth) {
    values.push({
      type: ATTRIBUTES.username,
      value: Buffer.from(auth.username),
    });
    values.push({ type: ATTRIBUTES.realm, value: Buffer.from(auth.realm) });
    values.push({ type: ATTRIBUTES.nonce, value: Buffer.from(auth.nonce) });
  }
  const kind = options.kind ?? 'request';
  const type = stun.typeOf(stun.METHODS[method], kind);
  return stun.encode({
    type,
    transactionId,
    attributes: values,
    key: auth?.key,
    fingerprint: true,
  });
};

const codeOf = (buffer) => {
  const message = stun.decode(buffer);
  const value = stun.find(message, ATTRIBUTES.errorCode)?.value;
  return value ? value[2] * 100 + value[3] : 0;
};

const expectCode = (reply, code, key) => {
  assert.equal(codeOf(reply), code);
  const message = stun.decode(reply);
  assert.equal(stun.verifyFingerprint(reply, message), true);
  if (key) assert.equal(stun.verifyIntegrity(reply, message, key), true);
};

const peerAttribute = (transactionId, port, address = '127.0.0.1') => {
  const family = net.isIP(address) === 4 ? 'IPv4' : 'IPv6';
  const value = stun.writeAddress({ address, port, family }, transactionId);
  return { type: ATTRIBUTES.xorPeerAddress, value };
};

const requestPeer = (port, attributes = []) => {
  const transactionId = crypto.randomBytes(12);
  const peer = peerAttribute(transactionId, port);
  return { transactionId, attributes: attributes.concat([peer]) };
};

const channelNumber = (number) => {
  const value = Buffer.alloc(4);
  value.writeUInt16BE(number, 0);
  return { type: ATTRIBUTES.channelNumber, value };
};

const channelPacket = (number, data, isPadded = false) => {
  const size = isPadded ? Math.ceil(data.length / 4) * 4 : data.length;
  const buffer = Buffer.alloc(4 + size);
  buffer.writeUInt16BE(number, 0);
  buffer.writeUInt16BE(data.length, 2);
  data.copy(buffer, 4);
  return buffer;
};

const appendUnsigned = (signed, attribute) => {
  const message = stun.decode(signed);
  const integrity = stun.find(message, ATTRIBUTES.messageIntegrity);
  const end = integrity.offset + stun.INTEGRITY_SIZE;
  const tail = stun.attribute(attribute.type, attribute.value);
  const forged = Buffer.concat([signed.subarray(0, end), tail]);
  forged.writeUInt16BE(forged.length - stun.HEADER_SIZE, 2);
  return forged;
};

const assertAllocated = (reply, key) => {
  expectCode(reply, 0, key);
  const message = stun.decode(reply);
  const { value } = stun.find(message, ATTRIBUTES.xorRelayedAddress);
  return stun.readAddress(value, message.transactionId);
};

const bindUdp = async (socket, port = 0, address = '127.0.0.1') => {
  const ready = once(socket, 'listening');
  socket.bind(port, address);
  await ready;
};

const reservePort = async (port) => {
  const socket = dgram.createSocket('udp4');
  try {
    await bindUdp(socket, port);
    return socket;
  } catch (error) {
    await closeSocket(socket);
    throw error;
  }
};

// Reserve the first port of each slice. An OS-assigned port can be too
// close to 65535 to fit the whole range.
const reserveRange = async (t, count, step = 1) => {
  const lastStart = 65536 - count;
  for (let attempt = 0; attempt < 100; attempt++) {
    const port = crypto.randomInt(49152, lastStart + 1);
    const sockets = [];
    const release = () => Promise.all(sockets.map(closeSocket));
    try {
      for (let i = 0; i < count; i += step) {
        sockets.push(await reservePort(port + i));
      }
      t.after(release);
      return { sockets, release, range: [port, port + count - 1] };
    } catch (error) {
      await release();
      if (error.code !== 'EADDRINUSE' && error.code !== 'EACCES') throw error;
    }
  }
  throw new Error('No UDP relay range available');
};

const listenTcp = async (port = 0) => {
  const server = net.createServer();
  const ready = once(server, 'listening');
  server.listen({ port, host: '127.0.0.1' });
  await ready;
  return server;
};

const assertUdpFree = async (port) => {
  const socket = await reservePort(port);
  await closeSocket(socket);
};

const assertTcpFree = async (port) => {
  const server = await listenTcp(port);
  await closeSocket(server);
};

const waitFree = async (assertFree, port) => {
  const deadline = Date.now() + 4000;
  let failure = new Error('Port stayed busy');
  while (Date.now() < deadline) {
    try {
      await assertFree(port);
      return;
    } catch (error) {
      failure = error;
      if (error.code !== 'EADDRINUSE') throw error;
      await delay(20);
    }
  }
  throw failure;
};

const waitUdpFree = (port) => waitFree(assertUdpFree, port);

const waitTcpFree = (port) => waitFree(assertTcpFree, port);

const createQueue = (label) => {
  const items = [];
  let pending = null;
  const takePending = () => {
    const current = pending;
    pending = null;
    clearTimeout(current.timer);
    return current;
  };
  const push = (item) => {
    if (pending) takePending().resolve(item);
    else items.push(item);
  };
  const fail = (error) => {
    if (pending) takePending().reject(error);
  };
  const next = (timeoutMs = 2000) => {
    if (items.length > 0) return Promise.resolve(items.shift());
    const { promise, resolve, reject } = Promise.withResolvers();
    const timer = setTimeout(() => {
      fail(new Error(`${label} response timeout`));
    }, timeoutMs);
    pending = { resolve, reject, timer };
    return promise;
  };
  return { push, fail, next };
};

const openUdp = async (t) => {
  const socket = dgram.createSocket('udp4');
  const { push, next } = createQueue('UDP');
  socket.on('message', push);
  t.after(() => closeSocket(socket));
  await bindUdp(socket);
  const send = (buffer, port) => {
    socket.send(buffer, port, '127.0.0.1');
  };
  return { socket, next, send, port: socket.address().port };
};

const openFrames = (socket) => {
  const { push, fail, next } = createQueue('stream');
  let buffer = Buffer.alloc(0);
  socket.on('error', fail);
  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length >= 4) {
      const isChannel = buffer[0] >= 0x40 && buffer[0] <= 0x4f;
      const size = buffer.readUInt16BE(2);
      const length = isChannel ? 4 + Math.ceil(size / 4) * 4 : 20 + size;
      if (buffer.length < length) return;
      push(buffer.subarray(0, length));
      buffer = buffer.subarray(length);
    }
  });
  return next;
};

const exchangeUdp = (socket, port, buffer, options = {}) =>
  new Promise((resolve, reject) => {
    const { address = '127.0.0.1', timeoutMs = 2000 } = options;
    let cleanup = null;
    const onMessage = (reply) => {
      cleanup();
      resolve(reply);
    };
    const onError = (error) => {
      cleanup();
      reject(error);
    };
    const timer = setTimeout(() => {
      onError(new Error('No STUN reply'));
    }, timeoutMs);
    cleanup = () => {
      clearTimeout(timer);
      socket.off('message', onMessage);
      socket.off('error', onError);
    };
    socket.once('message', onMessage);
    socket.once('error', onError);
    socket.send(buffer, port, address, (error) => {
      if (error) onError(error);
    });
  });

const waitForExit = async (child) => {
  const timer = setTimeout(() => {
    child.kill('SIGKILL');
  }, EXIT_MS);
  try {
    const result = await once(child, 'close');
    return result[0];
  } finally {
    clearTimeout(timer);
  }
};

// Replaces the opening of relays: the original one is passed as open
const mockRelay = (t, openRelay) => {
  const original = Allocation.prototype.openRelay;
  const replacement = {
    openRelay() {
      return openRelay(this, () => original.call(this));
    },
  };
  t.mock.method(Allocation.prototype, 'openRelay', replacement.openRelay);
};

const holdRelay = (t, opening) => {
  const started = Promise.withResolvers();
  mockRelay(t, async (allocation, open) => {
    const relay = await open();
    started.resolve();
    await opening.promise;
    return relay;
  });
  return started.promise;
};

const turnFixture = async (t, connect, options = {}) => {
  const { allowPrivate = true, release = null, settings = {} } = options;
  const reservations = await reserveRange(t, 4);
  const loaded = loadIce({
    ...turnOptions(),
    // Without the option the server applies its default private policy.
    allowPrivatePeers: allowPrivate || undefined,
    port: 0,
    listen: '127.0.0.1',
    relayPorts: reservations.range,
    ...settings,
  });
  const { ice } = loaded;
  t.after(async () => {
    if (release) release();
    await ice.close();
  });
  await ice.listen();
  const port = ice.ports.udp;
  const client = await connect(t, port);
  const peer = await openUdp(t);
  const auth = clientAuth(ice, 'socket-peer', client.port);
  const exchange = (method, attributes, identity = auth, settings = {}) => {
    const reply = client.next();
    client.send(packet(method, attributes, identity, settings), port);
    return reply;
  };
  const allocate = async () => {
    const reply = await exchange('allocate', [TRANSPORT]);
    return assertAllocated(reply, auth.key);
  };
  await reservations.release();
  return { ...loaded, client, peer, auth, port, exchange, allocate };
};

module.exports = {
  TRANSPORT,
  createLogger,
  loadIce,
  turnOptions,
  clientAuth,
  packet,
  codeOf,
  expectCode,
  peerAttribute,
  requestPeer,
  channelNumber,
  channelPacket,
  appendUnsigned,
  assertAllocated,
  bindUdp,
  reservePort,
  reserveRange,
  listenTcp,
  assertUdpFree,
  waitUdpFree,
  waitTcpFree,
  openUdp,
  openFrames,
  exchangeUdp,
  waitForExit,
  mockRelay,
  holdRelay,
  turnFixture,
};
