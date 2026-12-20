'use strict';

const stun = require('./stun.js');
const { tuple } = require('./sockets.js');

const SIGN_IN_TIMEOUT_MS = 10000;
const MAX_QUEUED_BYTES = 256 * 1024;
// Both STUN and ChannelData have their length in the first four bytes
const PREFIX_SIZE = 4;
const EMPTY_BUFFER = Buffer.alloc(0);

const isChannelData = (buffer) => buffer[0] >= 0x40 && buffer[0] <= 0x4f;

// Zero means that the stream cannot be read any further
const frameSize = (prefix) => {
  const length = prefix.readUInt16BE(2);
  if (isChannelData(prefix)) return PREFIX_SIZE + stun.paddedSize(length);
  const isMessage = prefix[0] < 0x40 && length % 4 === 0;
  return isMessage ? stun.HEADER_SIZE + length : 0;
};

// Owns an accepted TCP or TLS socket from the accept until it closes
class StreamConnection {
  constructor(server, socket, transport, group) {
    const { remoteAddress: address, remotePort: port } = socket;
    const remote = { address, port };
    const local = socket.address();
    this.server = server;
    this.socket = socket;
    // TLS replaces it after the handshake
    this.stream = socket;
    this.transport = transport;
    this.isStream = true;
    this.local = local;
    this.remote = remote;
    this.id = tuple(transport, local, remote);
    this.group = group;
    this.input = EMPTY_BUFFER;
    this.frame = Buffer.allocUnsafe(PREFIX_SIZE);
    this.filled = 0;
    this.blocked = null;
    this.deadline = null;
    this.isAllocated = false;
    this.isClosed = false;
    this.closed = new Promise((resolve) => {
      socket.once('close', () => {
        this.close();
        resolve();
      });
    });
    this.extend();
  }

  start(stream) {
    this.stream = stream;
    this.extend();
    stream.on('data', (chunk) => this.read(chunk));
    stream.on('drain', () => this.unblock());
    stream.on('error', (error) => {
      const { console } = this.server.options;
      console.warn(`ICE ${this.transport} client: ${error.message}`);
    });
    stream.resume();
  }

  // Only a sign-in or a live allocation keeps a stream past its deadline
  extend() {
    clearTimeout(this.deadline);
    if (this.isAllocated || this.isClosed) return;
    const expire = () => this.close();
    this.deadline = setTimeout(expire, SIGN_IN_TIMEOUT_MS).unref();
  }

  // Frames are handled one by one, the socket is not read in the meantime
  async read(chunk) {
    const { server, stream, remote } = this;
    this.input = chunk;
    let frame = this.nextFrame();
    while (frame) {
      const pending = server.receive(this, frame, remote);
      if (pending) {
        stream.pause();
        await pending;
        if (this.blocked) await this.blocked.promise;
      }
      frame = this.nextFrame();
    }
    if (!this.isClosed) stream.resume();
  }

  // A partial frame is kept in a buffer of its final size, so that small
  // chunks are copied once and hold no memory of their own
  nextFrame() {
    while (this.input.length > 0) {
      const { input, frame } = this;
      const copied = input.copy(frame, this.filled);
      this.input = input.subarray(copied);
      this.filled += copied;
      if (this.filled < frame.length) return null;
      const size = frameSize(frame);
      if (size > frame.length) {
        this.frame = Buffer.allocUnsafe(size);
        frame.copy(this.frame);
        continue;
      }
      this.frame = Buffer.allocUnsafe(PREFIX_SIZE);
      this.filled = 0;
      if (isChannelData(frame) || stun.isStun(frame)) return frame;
      this.close();
    }
    return null;
  }

  // Answers are always queued, so requests wait for a client that does not
  // read them
  reply(packet) {
    if (this.isClosed) return;
    this.write(packet);
    if (!this.blocked && this.isBehind()) {
      this.blocked = Promise.withResolvers();
    }
  }

  write(packet) {
    if (this.stream.writable) this.stream.write(packet);
  }

  // Relayed packets are dropped meanwhile: they would keep the queue from
  // becoming empty, which is when the socket reports drain
  isBehind() {
    if (this.blocked) return true;
    return this.stream.writableLength > MAX_QUEUED_BYTES;
  }

  unblock() {
    if (!this.blocked) return;
    this.blocked.resolve();
    this.blocked = null;
  }

  // A connection counts against its address until it has an allocation
  startAllocation() {
    this.isAllocated = true;
    clearTimeout(this.deadline);
    this.server.leaveGroup(this.group);
  }

  endAllocation() {
    this.isAllocated = false;
    if (this.isClosed) return;
    this.server.joinGroup(this.group);
    this.extend();
  }

  close() {
    if (this.isClosed) return;
    this.isClosed = true;
    clearTimeout(this.deadline);
    this.input = EMPTY_BUFFER;
    this.unblock();
    this.server.disconnect(this);
    this.stream.destroy();
    this.socket.destroy();
  }
}

module.exports = { isChannelData, StreamConnection };
