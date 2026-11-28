'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const path = require('node:path');

// A server that is down must cost a retry, not the process. The reconnect timer
// is the only handle left when the socket is closed, so if it is unref'd the
// agent exits 0 and stays gone wherever nothing restarts it.
test('the agent process stays alive and keeps re-dialling while the server is unreachable', async () => {
  const client = path.join(__dirname, '..', 'src', 'agentClient.js');
  const script = `
    const { createAgentClient } = require(${JSON.stringify(client)});
    const logger = { info: (m) => console.log(m), warn() {}, error() {} };
    createAgentClient({ serverUrl: 'http://127.0.0.1:1', token: 't', logger, backoff: { baseMs: 50, maxMs: 100 } }).start();
  `;
  const child = spawn(process.execPath, ['-e', script]);
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  let exited = null;
  child.on('exit', (code) => { exited = code; });
  await new Promise((resolve) => setTimeout(resolve, 1500));
  const dials = (out.match(/Connecting to/g) || []).length;
  child.kill();
  assert.strictEqual(exited, null, `agent exited with code ${exited} instead of retrying`);
  assert.ok(dials >= 3, `expected repeated dials, saw ${dials}`);
});
