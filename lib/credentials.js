'use strict';

const crypto = require('node:crypto');

const CREDENTIAL_TTL = 24 * 60 * 60;
// Keeps the expiry within the 12 digits of USERNAME_PATTERN
const MAX_CREDENTIAL_TTL = 0xffffffff;
const MAX_EXPIRY = 999_999_999_999;
const PEER_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const USERNAME_PATTERN = /^(\d{1,12}):([A-Za-z0-9_-]{1,128}):([1-9]\d{0,9})$/;
const PEER_ERROR =
  'peer must be a string of 1 to 128 characters from A-Z, a-z, 0-9, _ or -';
const SECRET_ERROR = 'secret must be a non-empty string';
const EXPIRY_ERROR = 'now and credentialTtl must give a valid expiry';
const NONCE_LIFETIME = 600;
const NONCE_TIME_SIZE = 4;
const NONCE_MAC_SIZE = 16;
const NONCE_SIZE = NONCE_TIME_SIZE + NONCE_MAC_SIZE;
const MAX_NONCE_LENGTH = 256;

const checkPeer = (peer) => {
  const isPeer = typeof peer === 'string' && PEER_PATTERN.test(peer);
  if (!isPeer) throw new Error(PEER_ERROR);
};

const password = (secret, username) => {
  const hmac = crypto.createHmac('sha1', secret).update(username);
  return hmac.digest('base64');
};

const credentials = (options) => {
  const { secret, peer } = options;
  if (typeof secret !== 'string' || !secret) throw new Error(SECRET_ERROR);
  checkPeer(peer);
  const now = options.now ?? Date.now();
  const credentialTtl = options.credentialTtl ?? CREDENTIAL_TTL;
  const expiry = Math.floor(now / 1000) + credentialTtl;
  const isTtl =
    Number.isInteger(credentialTtl) &&
    credentialTtl > 0 &&
    credentialTtl <= MAX_CREDENTIAL_TTL;
  const isExpiry = Number.isInteger(expiry) && expiry > 0;
  if (!isTtl || !isExpiry || expiry > MAX_EXPIRY) throw new Error(EXPIRY_ERROR);
  const username = `${expiry}:${peer}:${credentialTtl}`;
  const credential = password(secret, username);
  return { username, credential, expiry };
};

// Reads back a username that credentials() issued
const parseUsername = (username, maxTtl = MAX_CREDENTIAL_TTL) => {
  const match = USERNAME_PATTERN.exec(username);
  if (!match) return null;
  const ttl = Number(match[3]);
  if (ttl > maxTtl) return null;
  const expiry = Number(match[1]);
  return { expiry, peer: match[2], issued: expiry - ttl };
};

const nonceMac = (secret, time, remote) => {
  const hmac = crypto.createHmac('sha256', secret);
  const text = `${time}:${remote.address}:${remote.port}`;
  const digest = hmac.update(text).digest();
  return digest.subarray(0, NONCE_MAC_SIZE);
};

const createNonce = (secret, remote, now = Date.now()) => {
  const time = Math.floor(now / 1000);
  const mac = nonceMac(secret, time, remote);
  const nonce = Buffer.alloc(NONCE_SIZE);
  nonce.writeUInt32BE(time, 0);
  mac.copy(nonce, NONCE_TIME_SIZE);
  return nonce.toString('base64url');
};

const checkNonce = (secret, value, remote, now = Date.now()) => {
  if (value.length > MAX_NONCE_LENGTH) return false;
  const nonce = Buffer.from(value.toString(), 'base64url');
  if (nonce.length !== NONCE_SIZE) return false;
  const time = nonce.readUInt32BE(0);
  const age = Math.floor(now / 1000) - time;
  const expected = nonceMac(secret, time, remote);
  const supplied = nonce.subarray(NONCE_TIME_SIZE);
  const isValid = crypto.timingSafeEqual(expected, supplied);
  return isValid && age >= 0 && age < NONCE_LIFETIME;
};

module.exports = {
  CREDENTIAL_TTL,
  MAX_CREDENTIAL_TTL,
  checkPeer,
  password,
  credentials,
  parseUsername,
  createNonce,
  checkNonce,
};
