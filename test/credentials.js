'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { test } = require('node:test');

const { credentials, iceServers } = require('../metaice.js');
const { createNonce, checkNonce } = require('../lib/credentials.js');
const { parseUsername } = require('../lib/credentials.js');

const NOW = 1_700_000_000_999;
const REMOTE = { address: '192.0.2.1', port: 50000 };

test('REST credentials use expiry, peer and the configured TTL', () => {
  const secret = crypto.randomBytes(32).toString('hex');
  const options = { secret, peer: 'peer-ada', now: NOW };
  const result = credentials(options);
  const expiry = Math.floor(NOW / 1000) + 86400;
  assert.equal(result.expiry, expiry);
  assert.equal(result.username, `${expiry}:peer-ada:86400`);
  const expected = crypto
    .createHmac('sha1', secret)
    .update(result.username)
    .digest('base64');
  assert.equal(result.credential, expected);
  assert.deepEqual(credentials(options), result);
  const shorter = credentials({ ...options, credentialTtl: 60 });
  assert.equal(shorter.expiry, Math.floor(NOW / 1000) + 60);
  assert.notEqual(shorter.credential, result.credential);
  const other = credentials({ ...options, peer: 'peer-bob' });
  assert.notEqual(other.credential, result.credential);
});

test('the same deadline with a different lifetime gives a new login', () => {
  const options = { secret: 'secret', peer: 'ada', now: NOW };
  const first = credentials({ ...options, credentialTtl: 7200 });
  const now = NOW + 3600000;
  const next = credentials({ ...options, now, credentialTtl: 3600 });
  assert.equal(first.expiry, next.expiry);
  assert.notEqual(first.username, next.username);
  assert.notEqual(first.credential, next.credential);
  const old = `${first.expiry}:ada`;
  assert.equal(parseUsername(old), null);
  assert.equal(parseUsername(`${old}:0`), null);
  assert.equal(parseUsername(`${old}:4294967296`), null);
});

test('REST credentials reject invalid peers', () => {
  const secret = crypto.randomBytes(32).toString('hex');
  const invalid = ['team.7', '', 'a:b', 'a b', 'é', 'a'.repeat(129), 7, null];
  for (const peer of invalid) {
    assert.throws(() => credentials({ secret, peer }), /peer/);
  }
  assert.throws(() => credentials({ secret }), /peer/);
});

test('nonces are stateless, address bound and valid for ten minutes', () => {
  const secret = crypto.randomBytes(32).toString('hex');
  const nonce = createNonce(secret, REMOTE, NOW);
  assert.equal(createNonce(secret, REMOTE, NOW), nonce);
  assert.ok(checkNonce(secret, Buffer.from(nonce), REMOTE, NOW));
  assert.ok(checkNonce(secret, Buffer.from(nonce), REMOTE, NOW + 599000));
  assert.equal(
    checkNonce(secret, Buffer.from(nonce), REMOTE, NOW + 600000),
    false,
  );
  assert.equal(
    checkNonce(secret, Buffer.from(nonce), REMOTE, NOW - 1000),
    false,
  );
  assert.equal(
    checkNonce(
      secret,
      Buffer.from(nonce),
      { ...REMOTE, address: '192.0.2.2' },
      NOW,
    ),
    false,
  );
  const otherSecret = crypto.randomBytes(32).toString('hex');
  assert.equal(checkNonce(otherSecret, nonce, REMOTE, NOW), false);
  const forged = crypto.randomBytes(80).toString('base64url');
  assert.equal(checkNonce(secret, Buffer.from(forged), REMOTE, NOW), false);
  assert.equal(checkNonce(secret, Buffer.alloc(257, 'a'), REMOTE, NOW), false);
  assert.equal(nonce.length, 27);
  const bytes = Buffer.from(nonce, 'base64url');
  assert.equal(bytes.length, 20);
  assert.equal(bytes.readUInt32BE(0), Math.floor(NOW / 1000));
  for (const index of [0, 3, 4, 19]) {
    const tampered = Buffer.from(bytes);
    tampered[index] ^= 1;
    const value = tampered.toString('base64url');
    assert.equal(checkNonce(secret, value, REMOTE, NOW), false);
  }
  const short = bytes.subarray(0, 19).toString('base64url');
  assert.equal(checkNonce(secret, short, REMOTE, NOW), false);
  const long = Buffer.concat([bytes, Buffer.alloc(1)]).toString('base64url');
  assert.equal(checkNonce(secret, long, REMOTE, NOW), false);
});

test('ICE list advertises STUN and gates TURN on secret and peer', () => {
  const secret = crypto.randomBytes(32).toString('hex');
  const base = { name: 'turn.example.com', peer: 'peer', now: NOW };
  const stun = { urls: ['stun:turn.example.com:3478'] };
  assert.deepEqual(iceServers(base), [stun]);
  assert.deepEqual(iceServers({ ...base, secret, peer: '' }), [stun]);
  assert.throws(() => iceServers({ ...base, secret, peer: 'team.7' }), /peer/);
  const options = { ...base, secret, credentialTtl: 3600 };
  const identity = credentials(options);
  assert.deepEqual(iceServers(options), [
    stun,
    {
      urls: [
        'turn:turn.example.com:3478?transport=udp',
        'turn:turn.example.com:3478?transport=tcp',
      ],
      username: identity.username,
      credential: identity.credential,
    },
  ]);
});

test('ICE list uses selected name and ports without external entries', () => {
  const secret = crypto.randomBytes(32).toString('hex');
  const options = {
    name: '[2001:db8::1]',
    port: 12345,
    tlsPort: 12346,
    secret,
    peer: 'peer',
    now: NOW,
    host: 'ignored.example.com',
    external: [{ urls: ['stun:external.example.com:3478'] }],
  };
  const list = iceServers(options);
  assert.equal(list.length, 2);
  assert.deepEqual(list[0].urls, ['stun:[2001:db8::1]:12345']);
  assert.deepEqual(list[1].urls, [
    'turn:[2001:db8::1]:12345?transport=udp',
    'turn:[2001:db8::1]:12345?transport=tcp',
    'turns:[2001:db8::1]:12346?transport=tcp',
  ]);
});
