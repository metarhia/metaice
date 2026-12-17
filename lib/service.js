'use strict';

const { DEFAULT_RELAY_PORTS, IceServer } = require('./server.js');

const TURN_PROTOCOL = 'stun.turn';
const SLICE_ERROR = 'Invalid relay thread or port range';

const turnSecret = (source, scope) => {
  const protocols = scope.protocols;
  if (!Array.isArray(protocols)) return source.secret;
  if (protocols.includes(TURN_PROTOCOL)) return source.secret;
  return '';
};

const relaySlice = (range, index, count) => {
  const ports = range ?? DEFAULT_RELAY_PORTS;
  const first = ports[0];
  const last = ports[1];
  const total = last - first + 1;
  const countOk = Number.isInteger(count) && count >= 1 && count <= total;
  const indexOk = Number.isInteger(index) && index >= 0 && index < count;
  if (!countOk || !indexOk) throw new Error(SLICE_ERROR);
  const base = Math.floor(total / count);
  const extra = total % count;
  const width = index < extra ? base + 1 : base;
  const skipped = index * base + Math.min(index, extra);
  const start = first + skipped;
  const end = start + width - 1;
  return [start, end];
};

const listenService = async (options) => {
  const server = new IceServer(options);
  await server.listen();
  server.options.console.log(server.ports);
  const stop = () => server.close();
  return { stop };
};

const provideService = (options, thread) => {
  const relayPorts = relaySlice(options.relayPorts, thread.index, thread.count);
  const server = new IceServer({ ...options, relayPorts });
  server.schedule();
  const stop = () => server.close();
  const connection = (socket, info) => {
    const transport = info.tls ? 'tls' : 'tcp';
    if (server.admit(socket)) server.accept(socket, transport);
    if (!socket.destroyed) socket.resume();
  };
  const datagram = (buffer, remote, socket) => {
    const client = { socket, transport: 'udp' };
    return server.receive(client, buffer, remote);
  };
  return { connection, datagram, stop };
};

const start = async (options, context) => {
  const source = options ?? {};
  const scope = context ?? {};
  const secret = turnSecret(source, scope);
  const console = scope.console ?? source.console;
  const settings = { ...source, secret, console };
  const thread = scope.thread ?? null;
  if (thread === null) return listenService(settings);
  if (typeof thread !== 'object') throw new Error(SLICE_ERROR);
  return provideService(settings, thread);
};

module.exports = { relaySlice, start };
