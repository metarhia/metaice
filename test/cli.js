'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const dgram = require('node:dgram');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');

const { stun } = require('../metaice.js');
const { closeSocket } = require('../lib/sockets.js');
const helpers = require('./turn-helpers.js');

const { packet, bindUdp, listenTcp, waitTcpFree } = helpers;
const { exchangeUdp, waitForExit } = helpers;

const root = path.join(__dirname, '..');
const bin = path.join(root, 'bin', 'metaice.js');
const REPLY_MS = 300;
const READY_MS = 5000;

const waitForBinding = async (socket, port, buffer) => {
  const deadline = Date.now() + READY_MS;
  let failure = new Error('No STUN reply');
  while (Date.now() < deadline) {
    try {
      return await exchangeUdp(socket, port, buffer, { timeoutMs: REPLY_MS });
    } catch (error) {
      failure = error;
      await delay(30);
    }
  }
  throw failure;
};

const collect = (stream) => {
  let text = '';
  stream.setEncoding('utf8');
  stream.on('data', (chunk) => {
    text += chunk;
  });
  return () => text;
};

const spawnCli = (t, file, ipc = false) => {
  const stdio = ['ignore', 'pipe', 'pipe'];
  if (ipc) stdio.push('ipc');
  const child = spawn(process.execPath, [bin, file], {
    cwd: root,
    env: { ...process.env, FORCE_COLOR: '0', NO_COLOR: '1' },
    stdio,
  });
  const output = collect(child.stdout);
  const errors = collect(child.stderr);
  t.after(() => {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
    }
  });
  return { child, output, errors };
};

const configPath = (port, extension) =>
  path.join(os.tmpdir(), `metaice-${process.pid}-${port}${extension}`);

test('CLI', async (t) => {
  await t.test('answers Binding and shuts down cleanly', async (t) => {
    const reserved = await listenTcp();
    const { port } = reserved.address();
    await closeSocket(reserved);
    const file = configPath(port, '.js');
    const jsString = (value) => `'${value}'`;
    const isWindows = process.platform === 'win32';
    // kill('SIGTERM') force-terminates child processes on Windows.
    const onMessage =
      `process.once(${jsString('message')}, ` +
      `() => process.emit(${jsString('SIGTERM')}));`;
    const setup = isWindows ? [onMessage, ''] : [];
    const source = [
      `${jsString('use strict')};`,
      '',
      ...setup,
      'module.exports = {',
      `  listen: ${jsString('127.0.0.1')},`,
      `  port: ${port},`,
      `  secret: ${jsString('')},`,
      '};',
      '',
    ].join('\n');
    await fs.writeFile(file, source);
    t.after(() => fs.rm(file, { force: true }));
    const cli = spawnCli(t, file, isWindows);
    const socket = dgram.createSocket('udp4');
    t.after(() => closeSocket(socket));
    await bindUdp(socket);
    const request = packet('binding', []);
    const reply = await waitForBinding(socket, port, request);
    const message = stun.decode(reply);
    assert.ok(message);
    assert.equal(message.kind, 'success');
    assert.equal(message.method, stun.METHODS.binding);
    assert.equal(stun.verifyFingerprint(reply, message), true);
    const closed = waitForExit(cli.child);
    if (isWindows) cli.child.send('shutdown');
    else cli.child.kill('SIGTERM');
    const code = await closed;
    assert.equal(code, 0, cli.errors());
    assert.match(cli.output(), new RegExp(`tcp: ${port}`));
    await waitTcpFree(port);
  });

  await t.test('exits 1 when the port is taken', async (t) => {
    const holder = await listenTcp();
    t.after(() => closeSocket(holder));
    const { port } = holder.address();
    const file = configPath(port, '.json');
    const source = JSON.stringify({
      listen: '127.0.0.1',
      port,
      secret: '',
    });
    await fs.writeFile(file, source);
    t.after(() => fs.rm(file, { force: true }));
    const cli = spawnCli(t, file);
    const code = await waitForExit(cli.child);
    assert.equal(code, 1);
    assert.match(cli.errors(), /EADDRINUSE/);
    await closeSocket(holder);
    await waitTcpFree(port);
  });
});
