'use strict';

const net = require('node:net');

const { CREDENTIAL_TTL, MAX_CREDENTIAL_TTL } = require('./credentials.js');

const DEFAULT_PORT = 3478;
const DEFAULT_RELAY_PORTS = [49160, 49359];
const MAX_PORT = 65535;
const MAX_SECONDS = 0xffffffff;
const MAX_COUNT = Number.MAX_SAFE_INTEGER;
// RFC 8489 limits realm and software to fewer than 128 characters
const MAX_TEXT_LENGTH = 127;

const DEFAULTS = {
  listen: '0.0.0.0',
  port: DEFAULT_PORT,
  tlsPort: 0,
  publicAddress: '',
  secret: '',
  credentialTtl: CREDENTIAL_TTL,
  allocationsPerPeer: 10,
  allocationLifetime: [600, 3600],
  permissionLifetime: 300,
  channelLifetime: 600,
  relayBitrate: 5_000_000,
  allowPrivatePeers: false,
  maxConnections: 4096,
  connectionsPerAddress: 32,
  realm: 'metaice',
  software: 'metaice',
};
const INTEGERS = {
  port: { min: 0, max: MAX_PORT },
  tlsPort: { min: 0, max: MAX_PORT },
  credentialTtl: { min: 1, max: MAX_CREDENTIAL_TTL },
  allocationsPerPeer: { min: 1, max: MAX_COUNT },
  permissionLifetime: { min: 1, max: MAX_SECONDS },
  channelLifetime: { min: 1, max: MAX_SECONDS },
  relayBitrate: { min: 1, max: MAX_COUNT },
  maxConnections: { min: 1, max: MAX_COUNT },
  connectionsPerAddress: { min: 1, max: MAX_COUNT },
};
const TEXTS = ['listen', 'publicAddress', 'secret', 'realm', 'software'];

const check = (isValid, message) => {
  if (!isValid) throw new Error(message);
};

const integerRange = (name, value, max) => {
  const isPair = Array.isArray(value) && value.length === 2;
  const isInteger = isPair && value.every(Number.isInteger);
  const isOrdered = isInteger && value[0] >= 1 && value[0] <= value[1];
  const rule = `1 <= first <= last <= ${max}`;
  const isValid = isOrdered && value[1] <= max;
  check(isValid, `${name} must be two integers with ${rule}`);
  return Object.freeze(value.slice());
};

const relayRange = (ports = DEFAULT_RELAY_PORTS) =>
  integerRange('relayPorts', ports, MAX_PORT);

// The server relies on its options staying as they were checked here
const normalizeOptions = (options) => {
  const result = {};
  for (const name of Object.keys(DEFAULTS)) {
    result[name] = options[name] ?? DEFAULTS[name];
  }
  for (const name of Object.keys(INTEGERS)) {
    const value = result[name];
    const { min, max } = INTEGERS[name];
    const isValid = Number.isInteger(value) && value >= min && value <= max;
    check(isValid, `${name} must be an integer from ${min} to ${max}`);
  }
  for (const name of TEXTS) {
    check(typeof result[name] === 'string', `${name} must be a string`);
  }
  for (const name of ['realm', 'software']) {
    const isShort = result[name].length <= MAX_TEXT_LENGTH;
    check(isShort, `${name} must be shorter than 128 characters`);
  }
  const { publicAddress, allowPrivatePeers, allocationLifetime } = result;
  const isAddress = publicAddress === '' || net.isIP(publicAddress) !== 0;
  check(isAddress, 'publicAddress must be an IP address or empty');
  const isFlag = typeof allowPrivatePeers === 'boolean';
  check(isFlag, 'allowPrivatePeers must be true or false');
  const limits = ['allocationLifetime', allocationLifetime, MAX_SECONDS];
  result.allocationLifetime = integerRange(...limits);
  result.relayPorts = relayRange(options.relayPorts);
  const tls = options.tls ?? null;
  result.tls = tls && Object.freeze({ key: tls.key, cert: tls.cert });
  result.console = options.console ?? globalThis.console;
  return Object.freeze(result);
};

module.exports = { DEFAULT_PORT, relayRange, normalizeOptions };
