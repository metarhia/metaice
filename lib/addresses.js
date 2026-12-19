'use strict';

const net = require('node:net');

const stun = require('./stun.js');

const MAPPED_PREFIX = '::ffff:';
// Each BlockList lookup costs about a microsecond on every relayed packet
const NAT64_PATTERN = /^0{0,2}64:ff9b:/i;
const IPV4_SUBNETS = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];
const IPV6_SUBNETS = [
  ['::', 96],
  ['::ffff:0:0', 96],
  ['64:ff9b:1::', 48],
  ['2002::', 16],
  ['fc00::', 7],
  ['fe80::', 10],
  ['fec0::', 10],
  ['ff00::', 8],
];
const BLOCKED = (() => {
  const ipv4 = new net.BlockList();
  const ipv6 = new net.BlockList();
  const nat64 = new net.BlockList();
  for (let i = 0; i < IPV4_SUBNETS.length; i++) {
    const subnet = IPV4_SUBNETS[i];
    ipv4.addSubnet(subnet[0], subnet[1], 'ipv4');
  }
  for (let i = 0; i < IPV6_SUBNETS.length; i++) {
    const subnet = IPV6_SUBNETS[i];
    ipv6.addSubnet(subnet[0], subnet[1], 'ipv6');
  }
  // Well-known NAT64 prefix: the last 32 bits are the IPv4 destination
  nat64.addSubnet('64:ff9b::', 96, 'ipv6');
  return { ipv4, ipv6, nat64 };
})();

const embeddedIpv4 = (address) => {
  const bytes = stun.parseV6(address);
  return bytes.subarray(12).join('.');
};

const isPrivate = (address) => {
  const family = net.isIP(address);
  if (family === 4) return BLOCKED.ipv4.check(address, 'ipv4');
  if (family !== 6) return true;
  const hasPrefix = NAT64_PATTERN.test(address);
  const isNat64 = hasPrefix && BLOCKED.nat64.check(address, 'ipv6');
  if (!isNat64) return BLOCKED.ipv6.check(address, 'ipv6');
  const ipv4 = embeddedIpv4(address);
  return BLOCKED.ipv4.check(ipv4, 'ipv4');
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

// One IPv6 host usually owns a whole /64, so it counts as one address
const addressGroup = (address) => {
  const remote = mappedAddress({ address, port: 0 });
  if (remote.family === 'IPv4') return remote.address;
  const bytes = stun.parseV6(remote.address);
  return bytes.subarray(0, 8).toString('hex');
};

module.exports = { isPrivate, mappedAddress, addressGroup };
