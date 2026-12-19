'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { setImmediate: nextTurn } = require('node:timers/promises');

const helpers = require('./turn-helpers.js');
const { testTransport } = require('./turn-cases.js');

const { loadIce, turnOptions, clientAuth, packet, expectCode } = helpers;
const { assertUdpFree, reserveRange, openUdp, TRANSPORT } = helpers;
const { holdRelay, turnFixture } = helpers;

testTransport({ name: 'UDP', connect: openUdp, isStream: false });

test(
  'UDP pending replay shares a relay and the first response',
  { timeout: 10000 },
  async (t) => {
    const opening = Promise.withResolvers();
    const release = () => opening.resolve();
    const f = await turnFixture(t, openUdp, { release });
    const { ice, client, auth, port } = f;
    const started = Promise.withResolvers();
    const arrived = Promise.withResolvers();
    let binds = 0;
    let received = 0;
    const listener = ice.listeners.find((item) => item.transport === 'udp4');
    const onMessage = () => {
      received++;
      if (received === 3) arrived.resolve();
    };
    listener.socket.on('message', onMessage);
    t.after(() => listener.socket.off('message', onMessage));
    ice.openRelay = async (allocation) => {
      binds++;
      started.resolve();
      await opening.promise;
      return allocation.openRelay();
    };
    const transactionId = crypto.randomBytes(12);
    const request = packet('allocate', [TRANSPORT], auth, {
      transactionId,
    });
    client.send(request, port);
    await started.promise;
    client.send(request, port);
    const sameId = packet('allocate', [], auth, { transactionId });
    client.send(sameId, port);
    await arrived.promise;
    assert.equal(binds, 1);
    assert.equal(ice.allocations.size, 1);
    opening.resolve();
    const first = await client.next();
    const repeated = await client.next();
    const reused = await client.next();
    expectCode(first, 0, auth.key);
    assert.deepEqual(repeated, first);
    assert.deepEqual(reused, first);
    await assert.rejects(client.next(100), /timeout/);
  },
);

test(
  'listener failure waits for pending TURN relay cleanup',
  { timeout: 10000 },
  async (t) => {
    const reservations = await reserveRange(t, 2);
    const { ice } = loadIce({
      ...turnOptions(),
      port: 0,
      listen: '127.0.0.1',
      relayPorts: reservations.range,
    });
    const binding = Promise.withResolvers();
    const failBind = Promise.withResolvers();
    const opening = Promise.withResolvers();
    t.after(async () => {
      failBind.resolve();
      opening.resolve();
      await ice.close();
    });
    ice.bindTcp = async () => {
      binding.resolve();
      await failBind.promise;
      throw new Error('selected listener failure');
    };
    const started = holdRelay(ice, opening);
    const rejected = assert.rejects(ice.listen(), /selected listener failure/);
    await binding.promise;
    const port = ice.ports.udp;
    const client = await openUdp(t);
    await reservations.release();
    const auth = clientAuth(ice, 'pending-bind');
    client.send(packet('allocate', [TRANSPORT], auth), port);
    await started;
    const allocation = ice.allocations.values().next().value;
    const relayPort = allocation.port;
    failBind.resolve();
    await nextTurn();
    assert.equal(ice.isClosing, true);
    assert.equal(ice.closingAllocations.size, 1);
    opening.resolve();
    await rejected;
    await ice.close();
    assert.equal(ice.allocations.size, 0);
    assert.equal(ice.relayPorts.size, 0);
    assert.equal(ice.pendingRequests.size, 0);
    await assertUdpFree(relayPort);
    const replacement = loadIce({ port, listen: ice.options.listen }).ice;
    t.after(() => replacement.close());
    await replacement.listen();
    await replacement.close();
  },
);
