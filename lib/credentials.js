'use strict';

const crypto = require('node:crypto');

const CREDENTIAL_TTL = 24 * 60 * 60;
const PEER_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const PEER_ERROR =
  'peer must be a string of 1 to 128 characters from A-Z, a-z, 0-9, _ or -';
const NONCE_LIFETIME = 600;
const NONCE_TIME_SIZE = 4;
const NONCE_MAC_SIZE = 16;
const NONCE_SIZE = NONCE_TIME_SIZE + NONCE_MAC_SIZE;
const MAX_NONCE_LENGTH = 256;

const isPeer = (peer) => typeof peer === 'string' && PEER_PATTERN.test(peer);

const password = (secret, username) => {
  const hmac = crypto.createHmac('sha1', secret).update(username);
  return hmac.digest('base64');
};

const credentials = (options) => {
  const { secret, peer } = options;
  if (!isPeer(peer)) throw new Error(PEER_ERROR);
  const now = options.now ?? Date.now();
  const credentialTtl = options.credentialTtl ?? CREDENTIAL_TTL;
  const expiry = Math.floor(now / 1000) + credentialTtl;
  const username = `${expiry}:${peer}`;
  const credential = password(secret, username);
  return { username, credential, expiry };
};

const nonceMac = (secret, time, address) => {
  const hmac = crypto.createHmac('sha256', secret);
  const digest = hmac.update(`${time}:${address}`).digest();
  return digest.subarray(0, NONCE_MAC_SIZE);
};

const createNonce = (secret, address, now = Date.now()) => {
  const time = Math.floor(now / 1000);
  const mac = nonceMac(secret, time, address);
  const nonce = Buffer.alloc(NONCE_SIZE);
  nonce.writeUInt32BE(time, 0);
  mac.copy(nonce, NONCE_TIME_SIZE);
  return nonce.toString('base64url');
};

const checkNonce = (secret, value, address, now = Date.now()) => {
  if (!value || value.length > MAX_NONCE_LENGTH) return false;
  const nonce = Buffer.from(value.toString(), 'base64url');
  if (nonce.length !== NONCE_SIZE) return false;
  const time = nonce.readUInt32BE(0);
  const age = Math.floor(now / 1000) - time;
  const expected = nonceMac(secret, time, address);
  const supplied = nonce.subarray(NONCE_TIME_SIZE);
  const isValid = crypto.timingSafeEqual(expected, supplied);
  return isValid && age >= 0 && age < NONCE_LIFETIME;
};

module.exports = {
  CREDENTIAL_TTL,
  isPeer,
  password,
  credentials,
  createNonce,
  checkNonce,
};
