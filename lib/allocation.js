'use strict';

const crypto = require('node:crypto');
const dgram = require('node:dgram');
const { once } = require('node:events');
const net = require('node:net');

const stun = require('./stun.js');
const policy = require('./addresses.js');
const { isPrivate, canonicalAddress, isLoopback } = policy;
const { closeSocket } = require('./sockets.js');

const { ATTRIBUTES } = stun;
const DATA_INDICATION = stun.typeOf(stun.METHODS.data, 'indication');
const PEER_SIZES = { 1: 8, 2: 20 };
const RELAY_FAMILIES = {
  IPv4: { type: 'udp4', wildcard: '0.0.0.0', version: 4 },
  IPv6: { type: 'udp6', wildcard: '::', version: 6 },
};
const MAX_PERMISSIONS = 1024;
const MAX_UDP_PAYLOAD = 65507;
const MAX_INDICATION_DATA = 65400;
const FIRST_CHANNEL = 0x4000;
const LAST_CHANNEL = 0x4fff;

const bindRelay = async (options, port, address) => {
  const relay = dgram.createSocket(options);
  try {
    relay.bind(port, address);
    await once(relay, 'listening');
    return relay;
  } catch {
    await closeSocket(relay);
    return null;
  }
};

const settleRelay = async (opening) => {
  try {
    return await opening;
  } catch {
    return null;
  }
};

const readPeer = (attribute, transactionId) => {
  if (!attribute) return null;
  const { value } = attribute;
  const size = PEER_SIZES[value[1]];
  if (value.length !== size) return null;
  const { family, address, port } = stun.readAddress(value, transactionId);
  return { family, address: canonicalAddress(address), port };
};

const peerId = (address, port) => `${address}:${port}`;

class Allocation {
  constructor(server, options) {
    const { id, client, remote, auth, transactionId } = options;
    const { family, address, hosts, lifetime } = options;
    const { port, tlsPort, relayBitrate } = server.options;
    const { udp, tls } = server.ports;
    const now = Date.now();
    this.server = server;
    this.id = id;
    this.client = client;
    this.remote = remote;
    this.username = auth.username;
    this.peer = auth.peer;
    this.credentialExpiry = auth.expiry;
    this.transactionId = Buffer.from(transactionId);
    this.family = family;
    this.address = address;
    this.port = 0;
    this.hosts = hosts;
    // The port the client came to is the only one known for an impress listener
    this.listenerPorts = [port, tlsPort, udp, tls, client.local.port];
    this.response = null;
    this.opening = null;
    this.relay = null;
    this.closing = null;
    this.created = now;
    this.expires = now + lifetime * 1000;
    this.permissions = new Map();
    // The same bindings by channel number and by peer
    this.channels = new Map();
    this.peers = new Map();
    this.tokens = relayBitrate / 8;
    this.sampled = now;
    this.sent = 0;
    this.received = 0;
    this.dropped = 0;
  }

  // Resolves to false when there is no relay or the allocation was closed
  async open() {
    this.opening = settleRelay(this.openRelay());
    const relay = await this.opening;
    if (!relay || this.closing) {
      await this.close();
      return false;
    }
    this.relay = relay;
    this.log('create');
    return true;
  }

  async openRelay() {
    const { options, relayPorts } = this.server;
    const { listen } = options;
    const { type, wildcard, version } = RELAY_FAMILIES[this.family];
    const settings = { type, ipv6Only: version === 6 };
    const address = net.isIP(listen) === version ? listen : wildcard;
    const last = options.relayPorts[1];
    for (let port = options.relayPorts[0]; port <= last; port++) {
      if (this.closing) return null;
      const key = `${type}:${port}`;
      if (relayPorts.has(key)) continue;
      relayPorts.add(key);
      const relay = await bindRelay(settings, port, address);
      if (!relay) {
        relayPorts.delete(key);
        continue;
      }
      this.port = port;
      relay.on('error', (error) => {
        options.console.warn(`TURN relay UDP: ${error.code}`);
        this.server.discard(this);
      });
      relay.on('message', (buffer, remote) => this.fromPeer(buffer, remote));
      relay.once('close', () => relayPorts.delete(key));
      return relay;
    }
    return null;
  }

  // A repeated Allocate gets the first response, also while the relay opens
  replay(message, auth) {
    const isRepeated = this.transactionId.equals(message.transactionId);
    const isOwner = this.username === auth.username;
    return isRepeated && isOwner ? this.response : { code: 437 };
  }

  // Rules for an IP address, which a permission opens with all its ports
  addressError(peer) {
    if (!peer) return 400;
    const { allowPrivatePeers } = this.server.options;
    if (!allowPrivatePeers && isPrivate(peer.address)) return 403;
    return peer.family === this.family ? 0 : 443;
  }

  // Relays reach peers and other relays, never the listeners of the server
  isListener({ address, port }) {
    if (!this.listenerPorts.includes(port)) return false;
    return this.hosts.has(address) || isLoopback(address);
  }

  permission(message) {
    const granted = new Set();
    for (let i = 0; i < message.attributes.length; i++) {
      const attribute = message.attributes[i];
      if (attribute.type !== ATTRIBUTES.xorPeerAddress) continue;
      const peer = readPeer(attribute, message.transactionId);
      const code = this.addressError(peer);
      if (code) return { code };
      granted.add(peer.address);
    }
    if (!granted.size) return { code: 400 };
    if (!this.hasRoom(granted)) return { code: 508 };
    this.permit(granted);
    return { attributes: [] };
  }

  channelBind(message) {
    const number = stun.find(message, ATTRIBUTES.channelNumber)?.value;
    if (!number || number.length !== 4) return { code: 400 };
    const channel = number.readUInt16BE(0);
    const isInRange = channel >= FIRST_CHANNEL && channel <= LAST_CHANNEL;
    if (!isInRange) return { code: 400 };
    const attribute = stun.find(message, ATTRIBUTES.xorPeerAddress);
    const peer = readPeer(attribute, message.transactionId);
    const code = this.addressError(peer);
    if (code) return { code };
    if (peer.port === 0) return { code: 400 };
    if (this.isListener(peer)) return { code: 403 };
    const id = peerId(peer.address, peer.port);
    this.dropExpired(this.channels.get(channel));
    this.dropExpired(this.peers.get(id));
    const current = this.channels.get(channel);
    if (current !== this.peers.get(id)) return { code: 400 };
    const granted = new Set([peer.address]);
    if (!this.hasRoom(granted)) return { code: 508 };
    const { channelLifetime } = this.server.options;
    const expires = Date.now() + channelLifetime * 1000;
    const binding = { channel, id, peer, expires };
    this.channels.set(channel, binding);
    this.peers.set(id, binding);
    this.permit(granted);
    return { attributes: [] };
  }

  dropExpired(binding) {
    if (!binding || binding.expires > Date.now()) return;
    this.channels.delete(binding.channel);
    this.peers.delete(binding.id);
  }

  // Expired permissions are looked for only when they take needed places
  hasRoom(addresses) {
    const { permissions } = this;
    if (permissions.size + addresses.size <= MAX_PERMISSIONS) return true;
    const now = Date.now();
    for (const address of permissions.keys()) {
      if (permissions.get(address) <= now) permissions.delete(address);
    }
    const added = addresses.difference(permissions);
    return permissions.size + added.size <= MAX_PERMISSIONS;
  }

  permit(addresses) {
    const { permissionLifetime } = this.server.options;
    const expires = Date.now() + permissionLifetime * 1000;
    for (const address of addresses) this.permissions.set(address, expires);
  }

  // Permissions are added after addressError and removed by close
  isPermitted(address) {
    const now = Date.now();
    if (this.expires <= now) return false;
    return (this.permissions.get(address) ?? 0) > now;
  }

  take(sizeBytes) {
    const now = Date.now();
    const capacity = this.server.options.relayBitrate / 8;
    const elapsed = Math.max(0, now - this.sampled);
    const refill = (elapsed * capacity) / 1000;
    this.tokens = Math.min(capacity, this.tokens + refill);
    this.sampled = now;
    if (sizeBytes > this.tokens) {
      this.dropped += sizeBytes;
      return false;
    }
    this.tokens -= sizeBytes;
    return true;
  }

  toPeer(peer, data) {
    if (!this.isPermitted(peer.address)) return;
    if (data.length > MAX_UDP_PAYLOAD || !this.take(data.length)) return;
    try {
      this.relay.send(data, peer.port, peer.address, (error) => {
        if (error) this.dropped += data.length;
        else this.sent += data.length;
      });
    } catch {
      this.dropped += data.length;
    }
  }

  indication(message) {
    const attribute = stun.find(message, ATTRIBUTES.xorPeerAddress);
    const peer = readPeer(attribute, message.transactionId);
    const data = stun.find(message, ATTRIBUTES.data)?.value;
    if (!peer || !data) return;
    if (peer.port === 0 || this.isListener(peer)) return;
    this.toPeer(peer, data);
  }

  channelData(buffer) {
    if (buffer.length < 4) return;
    const size = buffer.readUInt16BE(2);
    const end = size + 4;
    if (end > buffer.length || buffer.length > stun.paddedSize(end)) return;
    const binding = this.channels.get(buffer.readUInt16BE(0));
    if (!binding || binding.expires <= Date.now()) return;
    this.toPeer(binding.peer, buffer.subarray(4, end));
  }

  fromPeer(buffer, remote) {
    const { client } = this;
    if (!this.isPermitted(remote.address)) return;
    // TURN carries datagrams, so a stream that is behind loses whole ones
    if (client.isStream && client.isBehind()) {
      this.dropped += buffer.length;
      return;
    }
    if (!this.take(buffer.length)) return;
    const packet = this.peerPacket(buffer, remote);
    if (!packet) return;
    this.received += buffer.length;
    this.server.write(client, packet, this.remote);
  }

  peerPacket(buffer, remote) {
    const { address, port } = remote;
    const binding = this.peers.get(peerId(address, port));
    if (binding && binding.expires > Date.now()) {
      const { length } = buffer;
      const size = this.client.isStream ? stun.paddedSize(length) : length;
      const packet = Buffer.alloc(4 + size);
      packet.writeUInt16BE(binding.channel, 0);
      packet.writeUInt16BE(length, 2);
      buffer.copy(packet, 4);
      return packet;
    }
    if (buffer.length > MAX_INDICATION_DATA) return null;
    const transactionId = crypto.randomBytes(12);
    const peer = { family: this.family, address, port };
    const value = stun.writeAddress(peer, transactionId);
    const attributes = [
      { type: ATTRIBUTES.xorPeerAddress, value },
      { type: ATTRIBUTES.data, value: buffer },
    ];
    const type = DATA_INDICATION;
    return stun.encode({ type, transactionId, attributes, fingerprint: true });
  }

  log(action) {
    const { client, peer, port, sent, received, dropped } = this;
    const seconds = Math.floor((Date.now() - this.created) / 1000);
    this.server.options.console.log(
      `TURN ${action} peer=${peer} client=${client.transport} ` +
        `relay=udp:${port} sent=${sent} received=${received} ` +
        `dropped=${dropped} seconds=${seconds}`,
    );
  }

  close() {
    if (!this.closing) {
      this.closing = this.dispose();
      this.server.closingAllocations.add(this.closing);
    }
    return this.closing;
  }

  async dispose() {
    const { server, client } = this;
    server.allocations.delete(this.id);
    if (client.isStream) client.endAllocation();
    this.permissions.clear();
    this.channels.clear();
    this.peers.clear();
    try {
      const relay = await this.opening;
      if (relay) await closeSocket(relay);
      if (this.relay) this.log('delete');
    } finally {
      server.closingAllocations.delete(this.closing);
    }
  }
}

module.exports = { Allocation };
