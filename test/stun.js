'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { test } = require('node:test');

const { stun } = require('../metaice.js');

test('STUN codec', async (t) => {
  const hex = (lines) => Buffer.from(lines.join(''), 'hex');
  const password = 'VOkJxbRl1RmTxUk/WvJxBt';
  const request = hex([
    '000100582112a442b7e7a701bc34d686fa87dfae',
    '802200105354554e207465737420636c69656e74',
    '002400046e0001ff80290008932ff9b151263b36',
    '000600096576746a3a6836765920202000080014',
    '9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2',
    '80280004e57a3bcf',
  ]);
  const ipv4 = hex([
    '0101003c2112a442b7e7a701bc34d686fa87dfae',
    '8022000b7465737420766563746f722000200008',
    '0001a147e112a643000800142b91f599fd9e90c3',
    '8c7489f92af9ba53f06be7d780280004c07d4c96',
  ]);
  const ipv6 = hex([
    '010100482112a442b7e7a701bc34d686fa87dfae',
    '8022000b7465737420766563746f722000200014',
    '0002a1470113a9faa5d3f179bc25f4b5bed2b9d9',
    '00080014a382954e4be67bf11784c97c8292c275',
    'bfe3ed4180280004c8fb0b4c',
  ]);

  const check = (packet) => {
    const message = stun.decode(packet);
    assert.ok(message);
    assert.ok(stun.verifyIntegrity(packet, message, password));
    assert.ok(stun.verifyFingerprint(packet, message));
    return message;
  };

  await t.test('RFC 5769 request keeps space padding', async () => {
    const message = check(request);
    assert.strictEqual(message.method, stun.METHODS.binding);
    assert.strictEqual(message.kind, 'request');
    const username = stun.find(message, stun.ATTRIBUTES.username);
    assert.strictEqual(username.value.toString(), 'evtj:h6vY');
    assert.ok(request.includes(0x20));
  });

  await t.test('RFC 5769 IPv4 XOR-MAPPED-ADDRESS', async () => {
    const message = check(ipv4);
    const name = stun.ATTRIBUTES.xorMappedAddress;
    const mapped = stun.readAddress(
      stun.find(message, name).value,
      message.transactionId,
    );
    assert.deepStrictEqual(mapped, {
      family: 'IPv4',
      address: '192.0.2.1',
      port: 32853,
    });
  });

  await t.test('RFC 5769 IPv6 XOR-MAPPED-ADDRESS', async () => {
    const message = check(ipv6);
    const name = stun.ATTRIBUTES.xorMappedAddress;
    const mapped = stun.readAddress(
      stun.find(message, name).value,
      message.transactionId,
    );
    const address = '2001:db8:1234:5678:11:2233:4455:6677';
    assert.deepStrictEqual(mapped, {
      family: 'IPv6',
      address,
      port: 32853,
    });
  });

  await t.test('message types for Allocate and Send', async () => {
    const allocate = stun.typeOf(stun.METHODS.allocate, 'error');
    const send = stun.typeOf(stun.METHODS.send, 'indication');
    assert.strictEqual(allocate, 0x0113);
    assert.strictEqual(send, 0x0016);
    assert.strictEqual(stun.methodOf(allocate), 0x003);
    assert.strictEqual(stun.classOf(send), 'indication');
  });

  await t.test('long-term integrity round trip', async () => {
    const transactionId = crypto.randomBytes(12);
    const key = stun.longTermKey('ada', 'xxii', 'secret');
    const unknown = Buffer.from([0x0a, 0x0b, 0x0c]);
    const attributes = [{ type: 0x0002, value: unknown }];
    const type = stun.typeOf(stun.METHODS.binding, 'request');
    const packet = stun.encode({
      type,
      transactionId,
      attributes,
      key,
      fingerprint: true,
    });
    const message = stun.decode(packet);
    assert.ok(stun.verifyIntegrity(packet, message, key));
    assert.ok(stun.verifyFingerprint(packet, message));
    const found = stun.find(message, 0x0002);
    assert.strictEqual(found.value.length, 3);
    assert.ok(found.value.equals(unknown));
  });

  await t.test('address round trip and non-STUN input', async () => {
    const transactionId = crypto.randomBytes(12);
    const ipv4Address = { family: 'IPv4', address: '192.0.2.1', port: 32853 };
    const encoded4 = stun.writeAddress(ipv4Address, transactionId);
    const read4 = stun.readAddress(encoded4, transactionId);
    assert.deepStrictEqual(read4, ipv4Address);
    const address = '2001:db8:1234:5678:11:2233:4455:6677';
    const ipv6Address = { family: 'IPv6', address, port: 32853 };
    const encoded6 = stun.writeAddress(ipv6Address, transactionId);
    const read6 = stun.readAddress(encoded6, transactionId);
    assert.deepStrictEqual(read6, ipv6Address);
    assert.strictEqual(stun.decode(Buffer.from('hello')), null);
    assert.strictEqual(stun.decode(Buffer.alloc(10)), null);
  });
});

test('decode refuses more attributes than its bound', () => {
  const value = Buffer.alloc(0);
  const attributes = [
    { type: 0x0002, value },
    { type: 0x0004, value },
  ];
  const type = stun.typeOf(stun.METHODS.binding, 'request');
  const transactionId = crypto.randomBytes(12);
  const packet = stun.encode({ type, transactionId, attributes });
  assert.strictEqual(stun.decode(packet, 2).attributes.length, 2);
  assert.strictEqual(stun.decode(packet, 1), null);
  assert.strictEqual(stun.decode(packet).attributes.length, 2);
});

test('parseV6 reads a dotted IPv4 tail', () => {
  const addresses = ['::ffff:192.0.2.1', '64:ff9b::192.0.2.1'];
  const groups = ['::ffff:c000:201', '64:ff9b::c000:201'];
  for (let i = 0; i < addresses.length; i++) {
    assert.deepEqual(stun.parseV6(addresses[i]), stun.parseV6(groups[i]));
  }
});
