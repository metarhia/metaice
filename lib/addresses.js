'use strict';

const net = require('node:net');

const stun = require('./stun.js');

const MAPPED_PREFIX = '::ffff:';
const IPV4_SUBNETS = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];
const BLOCKED = (() => {
  const ipv4 = new net.BlockList();
  const ipv6 = new net.BlockList();
  for (let i = 0; i < IPV4_SUBNETS.length; i++) {
    const subnet = IPV4_SUBNETS[i];
    ipv4.addSubnet(subnet[0], subnet[1], 'ipv4');
  }
  ipv6.addAddress('::', 'ipv6');
  ipv6.addAddress('::1', 'ipv6');
  ipv6.addSubnet('fc00::', 7, 'ipv6');
  ipv6.addSubnet('fe80::', 10, 'ipv6');
  ipv6.addSubnet('ff00::', 8, 'ipv6');
  ipv6.addSubnet('::ffff:0:0', 96, 'ipv6');
  return { ipv4, ipv6 };
})();

const isPrivate = (address) => {
  const family = net.isIP(address);
  if (!family) return true;
  const type = family === 4 ? 'ipv4' : 'ipv6';
  return BLOCKED[type].check(address, type);
};

const mappedAddress = (remote) => {
  const { address, port } = remote;
  if (net.isIP(address) !== 6) return { family: 'IPv4', address, port };
  // Dual-stack sockets report IPv4 clients as ::ffff:a.b.c.d
  if (address.startsWith(MAPPED_PREFIX)) {
    const tail = address.slice(MAPPED_PREFIX.length);
    if (net.isIPv4(tail)) return { family: 'IPv4', address: tail, port };
  }
  const bytes = stun.parseV6(address);
  return { family: 'IPv6', address: stun.formatV6(bytes), port };
};

module.exports = { isPrivate, mappedAddress };
