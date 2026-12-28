'use strict';

const dgram = require('node:dgram');
const { once } = require('node:events');
const fs = require('node:fs/promises');
const net = require('node:net');
const tls = require('node:tls');

const stun = require('./stun.js');
const addresses = require('./addresses.js');
const { Allocation } = require('./allocation.js');
const { isChannelData, StreamConnection } = require('./connection.js');
const { normalizeOptions } = require('./options.js');
const { Revocations } = require('./revocations.js');
const { closeSocket, tuple } = require('./sockets.js');
const authentication = require('./credentials.js');
const { parseUsername, password, createNonce, checkNonce } = authentication;

const { ATTRIBUTES, METHODS } = stun;
const KNOWN_ATTRIBUTES = new Set(Object.values(ATTRIBUTES));
const TURN_REQUESTS = [
  METHODS.allocate,
  METHODS.refresh,
  METHODS.createPermission,
  METHODS.channelBind,
];
const REASONS = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  // An empty reason lets more 420 responses fit within their request
  420: '',
  437: 'Allocation Mismatch',
  438: 'Stale Nonce',
  440: 'Address Family not Supported',
  441: 'Wrong Credentials',
  442: 'Unsupported Transport Protocol',
  443: 'Peer Address Family Mismatch',
  486: 'Allocation Quota Reached',
  508: 'Insufficient Capacity',
};
const CHALLENGE_CODES = [401, 438];
const FAMILIES = {
  1: { family: 'IPv4', version: 4 },
  2: { family: 'IPv6', version: 6 },
};
const UDP_PROTOCOL = 17;
const SHARED_PORT_ATTEMPTS = 10;
const MAX_ATTRIBUTES = 64;
const SWEEP_INTERVAL_MS = 1000;
const HANDSHAKE_TIMEOUT_MS = 5000;
const CLOSED_ERROR = 'ICE server is closed';

const ignore = () => {};

const isPath = (value) => typeof value === 'string' && value !== '';

const unknownAttributes = (message) => {
  let types = null;
  for (let i = 0; i < message.attributes.length; i++) {
    const { type } = message.attributes[i];
    if (type >= 0x8000 || KNOWN_ATTRIBUTES.has(type)) continue;
    types ??= new Set();
    types.add(type);
  }
  return types;
};

const encodeTypes = (types) => {
  const value = Buffer.alloc(types.size * 2);
  let offset = 0;
  for (const type of types) offset = value.writeUInt16BE(type, offset);
  return value;
};

const isIntegrity = (attribute) =>
  attribute.type === ATTRIBUTES.messageIntegrity;

// Attributes after MESSAGE-INTEGRITY are not covered by it
const readMessage = (buffer) => {
  const message = stun.decode(buffer, MAX_ATTRIBUTES);
  if (!message) return null;
  const { length, attributes } = message;
  if (length + stun.HEADER_SIZE !== buffer.length) return null;
  const index = attributes.findIndex(isIntegrity);
  if (index < 0) return message;
  return { ...message, attributes: attributes.slice(0, index + 1) };
};

const lifetimeAttribute = (lifetime) => {
  const value = Buffer.alloc(4);
  value.writeUInt32BE(lifetime, 0);
  return { type: ATTRIBUTES.lifetime, value };
};

class IceServer {
  constructor(options = {}) {
    this.options = normalizeOptions(options);
    this.software = Buffer.from(this.options.software);
    this.realm = Buffer.from(this.options.realm);
    this.ports = { udp: 0, tcp: 0, tls: 0 };
    this.listeners = [];
    this.datagramClients = new WeakMap();
    this.connections = new Map();
    // Connections without an allocation, by address group
    this.groups = new Map();
    this.allocations = new Map();
    this.relayPorts = new Set();
    this.closingAllocations = new Set();
    this.revocations = new Revocations(this.options.credentialTtl);
    this.timer = null;
    this.listenPromise = null;
    this.closePromise = null;
    this.isClosing = false;
  }

  assertOpen() {
    if (this.isClosing) throw new Error(CLOSED_ERROR);
  }

  listen() {
    if (this.isClosing) return Promise.reject(new Error(CLOSED_ERROR));
    if (!this.listenPromise) this.listenPromise = this.open();
    return this.listenPromise;
  }

  async open() {
    try {
      await this.bindSharedPort();
      if (this.options.tlsPort) await this.bindTls(this.options.tlsPort);
      this.schedule();
    } catch (error) {
      this.isClosing = true;
      await this.release();
      throw error;
    }
  }

  async bindSharedPort() {
    const { listen, port } = this.options;
    for (let attempt = 1; ; attempt++) {
      this.assertOpen();
      try {
        const udp = await this.bindUdp('udp4', listen, port);
        const selected = udp.address().port;
        this.ports.udp = selected;
        await this.bindUdp('udp6', '::', selected);
        await this.bindTcp(selected);
        this.ports.tcp = selected;
        return;
      } catch (error) {
        const canRetry =
          port === 0 &&
          error.code === 'EADDRINUSE' &&
          attempt < SHARED_PORT_ATTEMPTS &&
          !this.isClosing;
        if (!canRetry) throw error;
        await this.release();
      }
    }
  }

  addListener(socket, transport) {
    socket.on('error', (error) => {
      this.options.console.warn(`ICE ${transport}: ${error.message}`);
    });
    this.listeners.push({ socket, transport });
  }

  async waitListening(socket) {
    await once(socket, 'listening');
    this.assertOpen();
  }

  async bindUdp(transport, address, port) {
    const ipv6Only = transport === 'udp6';
    const socket = dgram.createSocket({ type: transport, ipv6Only });
    this.addListener(socket, transport);
    socket.on('message', (buffer, remote) => {
      this.receiveDatagram(socket, buffer, remote);
    });
    socket.bind({ port, address });
    await this.waitListening(socket);
    return socket;
  }

  async bindTcp(port) {
    const socket = net.createServer();
    this.addListener(socket, 'tcp');
    socket.on('connection', (client) => this.accept(client, 'tcp'));
    socket.listen({ port, host: this.options.listen });
    await this.waitListening(socket);
  }

  async bindTls(port) {
    const paths = this.options.tls;
    const hasPaths = paths && isPath(paths.key) && isPath(paths.cert);
    if (!hasPaths) throw new Error('TLS requires key and cert PEM file paths');
    const files = [fs.readFile(paths.key), fs.readFile(paths.cert)];
    const pem = await Promise.all(files);
    this.assertOpen();
    const handshakeTimeout = HANDSHAKE_TIMEOUT_MS;
    const options = { key: pem[0], cert: pem[1], handshakeTimeout };
    const socket = tls.createServer(options);
    this.addListener(socket, 'tls');
    socket.on('connection', (client) => this.admit(client, 'tls'));
    socket.on('secureConnection', (stream) => {
      const { remoteAddress, remotePort } = stream;
      const remote = { address: remoteAddress, port: remotePort };
      const id = tuple('tls', stream.address(), remote);
      this.connections.get(id)?.start(stream);
    });
    // Node reports a handshake timeout here and leaves the socket open
    socket.on('tlsClientError', (error, client) => client.destroy());
    socket.listen({ port, host: this.options.listen });
    await this.waitListening(socket);
    this.ports.tls = socket.address().port;
  }

  accept(socket, transport) {
    this.admit(socket, transport)?.start(socket);
  }

  admit(socket, transport) {
    const { maxConnections, connectionsPerAddress } = this.options;
    const { remoteAddress } = socket;
    const isFull = this.connections.size >= maxConnections;
    // A peer that reset the connection leaves a socket without an address
    const isGone = socket.destroyed || !remoteAddress;
    const isRefused = this.isClosing || isFull || isGone;
    const group = isRefused ? '' : addresses.addressGroup(remoteAddress);
    const count = this.groups.get(group) ?? 0;
    if (isRefused || count >= connectionsPerAddress) {
      socket.destroy();
      return null;
    }
    const connection = new StreamConnection(this, socket, transport, group);
    // The client can reuse its port before the old socket reports its end
    this.connections.get(connection.id)?.close();
    this.connections.set(connection.id, connection);
    this.joinGroup(group);
    return connection;
  }

  joinGroup(group) {
    const count = this.groups.get(group) ?? 0;
    this.groups.set(group, count + 1);
  }

  leaveGroup(group) {
    const count = this.groups.get(group);
    if (count > 1) this.groups.set(group, count - 1);
    else this.groups.delete(group);
  }

  // Called once by a connection that closes
  disconnect(connection) {
    const { id, group, isAllocated } = connection;
    this.connections.delete(id);
    if (!isAllocated) return void this.leaveGroup(group);
    this.discard(this.allocations.get(id));
  }

  receiveDatagram(socket, buffer, remote) {
    let client = this.datagramClients.get(socket);
    if (!client) {
      const local = socket.address();
      client = { socket, transport: 'udp', isStream: false, id: '', local };
      this.datagramClients.set(socket, client);
    }
    return this.receive(client, buffer, remote);
  }

  // Returns a promise for a request, null for what is handled at once
  receive(client, buffer, remote) {
    if (this.isClosing) return null;
    const id = client.id || tuple(client.transport, client.local, remote);
    if (isChannelData(buffer)) {
      this.active(id)?.channelData(buffer);
      return null;
    }
    const message = readMessage(buffer);
    if (!message) return null;
    const { method, kind } = message;
    if (kind === 'request') {
      return this.answer(client, id, message, remote, buffer);
    }
    const isSend = kind === 'indication' && method === METHODS.send;
    if (isSend && !unknownAttributes(message)) {
      this.active(id)?.indication(message);
    }
    return null;
  }

  async answer(client, id, message, remote, buffer) {
    const { method } = message;
    try {
      if (method === METHODS.binding) {
        const result = this.binding(message, remote);
        this.reply(client, message, remote, result, null);
      } else if (this.options.secret && TURN_REQUESTS.includes(method)) {
        const auth = this.authenticate(buffer, message, remote);
        const result = await this.request(client, id, message, remote, auth);
        this.reply(client, message, remote, result, auth.key);
      }
    } catch (error) {
      const { console } = this.options;
      console.warn(`ICE ${client.transport} request: ${error.message}`);
    }
  }

  binding(message, remote) {
    const unknown = unknownAttributes(message);
    if (unknown) return { code: 420, unknown };
    return { attributes: this.mapped(remote, message.transactionId) };
  }

  mapped(remote, transactionId) {
    const client = addresses.mappedAddress(remote);
    const value = stun.writeAddress(client, transactionId);
    return [
      { type: ATTRIBUTES.xorMappedAddress, value },
      { type: ATTRIBUTES.software, value: this.software },
    ];
  }

  reply(client, message, remote, result, key) {
    if (this.isClosing) return;
    const attributes = result.attributes?.slice() ?? [];
    if (result.code) {
      const reason = REASONS[result.code];
      const value = stun.errorCode(result.code, reason);
      attributes.push({ type: ATTRIBUTES.errorCode, value });
      const needsChallenge = CHALLENGE_CODES.includes(result.code);
      if (needsChallenge) {
        attributes.push({ type: ATTRIBUTES.realm, value: this.realm });
        const nonce = createNonce(this.options.secret, remote);
        attributes.push({ type: ATTRIBUTES.nonce, value: Buffer.from(nonce) });
      }
      if (result.unknown) {
        const types = encodeTypes(result.unknown);
        attributes.push({ type: ATTRIBUTES.unknownAttributes, value: types });
      }
    }
    const kind = result.code ? 'error' : 'success';
    const type = stun.typeOf(message.method, kind);
    const { transactionId } = message;
    const packet = stun.encode({
      type,
      transactionId,
      attributes,
      key,
      fingerprint: true,
    });
    // A UDP source may be forged, so a 420 must not amplify its request
    const isLarger = packet.length > stun.HEADER_SIZE + message.length;
    if (result.unknown && isLarger && !client.isStream) return;
    if (client.isStream) client.reply(packet);
    else this.write(client, packet, remote);
  }

  write(client, packet, remote) {
    if (client.isStream) return void client.write(packet);
    try {
      client.socket.send(packet, remote.port, remote.address, ignore);
    } catch {
      this.options.console.debug('ICE send failed');
    }
  }

  authenticate(buffer, message, remote) {
    const { secret, realm } = this.options;
    const read = (type) => stun.find(message, type)?.value ?? null;
    const username = read(ATTRIBUTES.username);
    const claimed = read(ATTRIBUTES.realm);
    const nonce = read(ATTRIBUTES.nonce);
    if (!read(ATTRIBUTES.messageIntegrity)) return { code: 401, key: null };
    if (!username || !claimed || !nonce) return { code: 400, key: null };
    const name = username.toString();
    const identity = parseUsername(name, this.options.credentialTtl);
    const now = Math.floor(Date.now() / 1000);
    const isLive = identity !== null && identity.expiry > now;
    if (!isLive || !claimed.equals(this.realm)) return { code: 401, key: null };
    const key = stun.longTermKey(name, realm, password(secret, name));
    const isGenuine = stun.verifyIntegrity(buffer, message, key);
    if (!isGenuine) return { code: 401, key: null };
    const { peer, issued } = identity;
    // Only the holder of a credential gets here, and the reply is the same
    if (this.revocations.has(peer, issued)) return { code: 401, key: null };
    if (!checkNonce(secret, nonce, remote)) return { code: 438, key };
    return { code: 0, username: name, peer, issued, key };
  }

  async request(client, id, message, remote, auth) {
    if (auth.code) return auth;
    if (client.isStream) client.extend();
    const unknown = unknownAttributes(message);
    if (unknown) return { code: 420, unknown };
    const { method } = message;
    if (method === METHODS.allocate) {
      return this.allocate(client, id, message, remote, auth);
    }
    const allocation = this.active(id);
    if (!allocation) return { code: 437 };
    if (allocation.username !== auth.username) return { code: 441 };
    if (method === METHODS.refresh) return this.refresh(allocation, message);
    if (method === METHODS.channelBind) return allocation.channelBind(message);
    return allocation.permission(message);
  }

  async refresh(allocation, message) {
    const requested = stun.find(message, ATTRIBUTES.requestedAddressFamily);
    const family = requested && FAMILIES[requested.value[0]]?.family;
    if (requested && family !== allocation.family) return { code: 443 };
    const lifetime = this.lifetime(message, true);
    if (lifetime < 0) return { code: 400 };
    if (lifetime === 0) await allocation.close();
    else allocation.expires = Date.now() + lifetime * 1000;
    return { attributes: [lifetimeAttribute(lifetime)] };
  }

  // The allocation that relays data for a 5-tuple
  active(id) {
    const allocation = this.allocations.get(id);
    if (!allocation || !allocation.relay) return null;
    if (allocation.expires > Date.now()) return allocation;
    this.discard(allocation);
    return null;
  }

  lifetime(message, isRefresh = false) {
    const attribute = stun.find(message, ATTRIBUTES.lifetime);
    const limits = this.options.allocationLifetime;
    if (!attribute) return limits[0];
    if (attribute.value.length !== 4) return -1;
    const lifetime = attribute.value.readUInt32BE(0);
    if (lifetime === 0 && isRefresh) return 0;
    return Math.min(limits[1], Math.max(limits[0], lifetime));
  }

  hasQuota(peer) {
    let count = 0;
    for (const allocation of this.allocations.values()) {
      if (allocation.peer === peer) count++;
    }
    return count < this.options.allocationsPerPeer;
  }

  allocate(client, id, message, remote, auth) {
    const current = this.active(id) ?? this.allocations.get(id);
    if (current) return current.replay(message, auth);
    const transport = stun.find(message, ATTRIBUTES.requestedTransport)?.value;
    if (!transport || transport.length !== 4) return { code: 400 };
    if (transport[0] !== UDP_PROTOCOL) return { code: 442 };
    const requested = stun.find(message, ATTRIBUTES.requestedAddressFamily);
    if (requested && requested.value.length !== 4) return { code: 400 };
    const selected = FAMILIES[requested ? requested.value[0] : 1];
    if (!selected) return { code: 440 };
    const { family, version } = selected;
    const entries = addresses.interfaceAddresses();
    const address = addresses.relayAddress(this.options, entries, version);
    if (!address) return { code: 440 };
    const lifetime = this.lifetime(message);
    if (lifetime < 0) return { code: 400 };
    if (!this.hasQuota(auth.peer)) return { code: 486 };
    const hosts = addresses.hostAddresses(this.options, entries);
    const { transactionId } = message;
    const allocation = new Allocation(this, {
      id,
      client,
      remote,
      auth,
      transactionId,
      family,
      address,
      hosts,
      lifetime,
    });
    this.allocations.set(id, allocation);
    if (client.isStream) client.startAllocation();
    allocation.response = this.activate(allocation, lifetime);
    return allocation.response;
  }

  async activate(allocation, lifetime) {
    const { remote, transactionId } = allocation;
    const isOpen = await allocation.open();
    if (!isOpen) return { code: 508 };
    const value = stun.writeAddress(allocation, transactionId);
    const attributes = this.mapped(remote, transactionId);
    attributes.push({ type: ATTRIBUTES.xorRelayedAddress, value });
    attributes.push(lifetimeAttribute(lifetime));
    return { attributes };
  }

  async discard(allocation) {
    try {
      await allocation.close();
    } catch {
      this.options.console.warn('TURN allocation close failed');
    }
  }

  // Refuses the credentials that the peers of the list got up to the given
  // times and closes their allocations
  revoke(list) {
    const { revocations } = this;
    revocations.add(list);
    for (const allocation of this.allocations.values()) {
      const { peer, credentialIssued, client } = allocation;
      if (!revocations.has(peer, credentialIssued)) continue;
      // Closing a stream also drops what waits in its queues
      if (client.isStream) client.close();
      else this.discard(allocation);
    }
  }

  schedule() {
    if (this.timer || this.isClosing || !this.options.secret) return;
    this.timer = setInterval(() => this.sweep(), SWEEP_INTERVAL_MS);
    this.timer.unref();
  }

  // Permissions and channels are checked when used, only relays hold sockets
  sweep(now = Date.now()) {
    for (const allocation of this.allocations.values()) {
      if (allocation.expires <= now) this.discard(allocation);
    }
    this.revocations.sweep(now);
  }

  stats() {
    const totals = { allocations: 0, sent: 0, received: 0, dropped: 0 };
    for (const allocation of this.allocations.values()) {
      totals.allocations++;
      totals.sent += allocation.sent;
      totals.received += allocation.received;
      totals.dropped += allocation.dropped;
    }
    return totals;
  }

  close() {
    if (!this.closePromise) {
      this.isClosing = true;
      this.closePromise = this.stop();
    }
    return this.closePromise;
  }

  async stop() {
    if (this.listenPromise) await Promise.allSettled([this.listenPromise]);
    await this.release();
  }

  // Closes everything the server owns at the moment
  async release() {
    clearInterval(this.timer);
    this.timer = null;
    const listeners = this.listeners.splice(0);
    const closing = listeners.map(({ socket }) => closeSocket(socket));
    for (const connection of this.connections.values()) {
      closing.push(connection.closed);
      connection.close();
    }
    for (const allocation of this.allocations.values()) allocation.close();
    closing.push(...this.closingAllocations);
    const results = await Promise.allSettled(closing);
    this.ports.udp = 0;
    this.ports.tcp = 0;
    this.ports.tls = 0;
    const failure = results.find((result) => result.status === 'rejected');
    if (failure) throw failure.reason;
  }
}

module.exports = { IceServer };
