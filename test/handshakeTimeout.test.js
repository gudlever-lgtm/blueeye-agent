'use strict';

const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const { createAgentClient } = require('../src/agentClient');

// A peer that accepts the TCP connection and then says nothing — what a proxy
// in front of a hung server looks like. The dial must give up and try again.
test('a handshake that is never answered times out and the client re-dials', async () => {
  const sockets = [];
  let accepted = 0;
  const server = net.createServer((s) => { accepted += 1; sockets.push(s); s.on('error', () => {}); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const client = createAgentClient({
    serverUrl: `http://127.0.0.1:${server.address().port}`,
    token: 't',
    logger: { info() {}, warn() {}, error() {} },
    backoff: { baseMs: 20, maxMs: 40 },
    handshakeTimeoutMs: 100,
  });
  client.start();
  await new Promise((resolve) => setTimeout(resolve, 800));
  client.stop();
  for (const s of sockets) s.destroy();
  await new Promise((resolve) => server.close(resolve));
  assert.ok(accepted >= 3, `expected repeated dials after the timeout, saw ${accepted}`);
});
