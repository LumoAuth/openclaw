// The guard that `npm test` loads before every test file (test/helpers/loopback-only.ts).
import assert from 'node:assert/strict';
import dns from 'node:dns';
import net from 'node:net';
import { describe, test } from 'node:test';
import { isLoopbackHost, refusedConnections, withExpectedRefusals } from './helpers/loopback-only.ts';

describe('test network guard', () => {
  test('loopback names and addresses are allowed, every other host is not', () => {
    for (const host of [undefined, '', 'localhost', 'LOCALHOST', 'api.localhost', '127.0.0.1', '127.8.9.10', '::1', '[::1]', '::ffff:127.0.0.1']) {
      assert.equal(isLoopbackHost(host), true, String(host));
    }
    for (const host of ['lumo.test', 'app.lumoauth.dev', 'example.com', '10.0.0.1', '192.168.1.1', '0.0.0.0', '1127.0.0.1', '127.0.0.1.example.com', '::', '2001:db8::1', 'localhost.example.com', 7]) {
      assert.equal(isLoopbackHost(host), false, String(host));
    }
  });

  test('a connection, a fetch and a name lookup to another host fail before anything is sent', async () => {
    const refused = await withExpectedRefusals(async () => {
      assert.throws(() => net.connect({ host: '192.0.2.1', port: 9 }), /test network guard: a connection to "192\.0\.2\.1" is not allowed/);
      assert.throws(() => net.connect(9, 'example.invalid'), /test network guard/);
      await assert.rejects(fetch('http://example.invalid/x'), (err: Error) => /test network guard/.test(String((err as { cause?: unknown }).cause ?? err)));
      await assert.rejects(fetch('https://example.invalid/x'), (err: Error) => /test network guard/.test(String((err as { cause?: unknown }).cause ?? err)));
      assert.throws(() => dns.lookup('example.invalid', () => {}), /test network guard: a name lookup to "example\.invalid" is not allowed/);
      await assert.rejects(async () => dns.promises.lookup('example.invalid'), /test network guard/);
    });
    assert.equal(refused.length, 6, refused.join('\n'));
  });

  test('outside its own test, a refused attempt is recorded and fails the test file', () => {
    // Nothing in this file left the machine. An attempt would be listed here,
    // written to standard error, and would set the exit code of the file to 1.
    assert.deepEqual(refusedConnections(), []);
  });

  test('a connection to this machine still works', async () => {
    const server = net.createServer((socket) => socket.end('ok'));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as net.AddressInfo).port;
    const text = await new Promise<string>((resolve, reject) => {
      const socket = net.connect(port, '127.0.0.1');
      let data = '';
      socket.on('data', (chunk) => (data += String(chunk)));
      socket.on('end', () => resolve(data));
      socket.on('error', reject);
    });
    assert.equal(text, 'ok');
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
});
