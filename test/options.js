'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');

const { IceServer, credentials } = require('../metaice.js');

const create = (options) => new IceServer(options);

test('invalid options are refused when the server is created', () => {
  const counts = [
    'credentialTtl',
    'allocationsPerPeer',
    'permissionLifetime',
    'channelLifetime',
    'relayBitrate',
    'maxConnections',
    'connectionsPerAddress',
  ];
  for (const name of counts) {
    for (const value of [0, -1, 1.5, NaN, Infinity, '8']) {
      const expected = new RegExp(`^Error: ${name} must`);
      assert.throws(() => create({ [name]: value }), expected);
    }
  }
  const cases = {
    port: [-1, 65536, NaN, '3478'],
    tlsPort: [-1, 65536, NaN, '5349'],
    allocationLifetime: [[0, 1], [2, 1], [1], [1, NaN], 600],
    allowPrivatePeers: ['false', 0, 1],
    publicAddress: ['turn.example.com', 7],
    secret: [7, Buffer.from('secret')],
    realm: [7, 'a'.repeat(128)],
    software: [7, 'a'.repeat(128)],
  };
  for (const name of Object.keys(cases)) {
    for (const value of cases[name]) {
      const expected = new RegExp(`^Error: ${name} must`);
      assert.throws(() => create({ [name]: value }), expected);
    }
  }
});

test('the server owns its options and leaves the logger alone', () => {
  const tls = { key: 'key.pem', cert: 'cert.pem' };
  const relayPorts = [50000, 50009];
  const allocationLifetime = [60, 120];
  const console = { ...globalThis.console };
  const source = { tls, relayPorts, allocationLifetime, console };
  const { options } = create(source);
  tls.key = 'other.pem';
  relayPorts[1] = 65535;
  allocationLifetime[1] = 9999;
  assert.equal(options.tls.key, 'key.pem');
  assert.deepEqual(options.relayPorts, [50000, 50009]);
  assert.deepEqual(options.allocationLifetime, [60, 120]);
  const owned = [options, options.tls, options.relayPorts];
  for (const value of owned) assert.equal(Object.isFrozen(value), true);
  assert.equal(options.console, console);
  assert.equal(Object.isFrozen(console), false);
});

test('credentials are issued only when the server can accept them', () => {
  const valid = { secret: 'secret', peer: 'ada' };
  assert.throws(() => credentials({ ...valid, secret: '' }), /secret/);
  for (const credentialTtl of [0, -1, 1.5, NaN, 0x100000000, 1e12]) {
    assert.throws(() => credentials({ ...valid, credentialTtl }), /expiry/);
  }
  assert.throws(() => credentials({ ...valid, now: NaN }), /expiry/);
});
