import assert from 'node:assert/strict';
import dns from 'node:dns';
import http from 'node:http';
import test from 'node:test';

import {
  OutboundError,
  createPinnedLookup,
  isBlockedAddress,
  performSecretRequest,
  resolveVettedAddress,
} from '../src/outbound.mjs';

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => server.close(resolve));
}

test('isBlockedAddress covers private, loopback, metadata, CGNAT, and IPv6 ranges', () => {
  const blocked = [
    '0.0.0.0',
    '0.1.2.3',
    '10.0.0.1',
    '10.255.255.255',
    '100.64.0.1',
    '100.127.255.255',
    '127.0.0.1',
    '127.9.9.9',
    '169.254.169.254',
    '172.16.0.1',
    '172.31.255.255',
    '192.168.1.1',
    '224.0.0.1',
    '239.255.255.255',
    '255.255.255.255',
    '::',
    '::1',
    'fe80::1',
    'fc00::1',
    'fd12:3456::1',
    'ff02::1',
    '::ffff:10.0.0.1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
  ];
  for (const address of blocked) {
    assert.equal(isBlockedAddress(address), true, address);
  }

  const allowed = ['1.1.1.1', '8.8.8.8', '93.184.216.34', '172.32.0.1', '2606:4700:4700::1111'];
  for (const address of allowed) {
    assert.equal(isBlockedAddress(address), false, address);
  }

  assert.equal(isBlockedAddress('not-an-ip'), true);
});

test('resolveVettedAddress permits only explicit literal loopback', async () => {
  assert.deepEqual(await resolveVettedAddress('127.0.0.1', { allowLoopback: true }), {
    address: '127.0.0.1',
    family: 4,
  });
  assert.deepEqual(await resolveVettedAddress('::1', { allowLoopback: true }), {
    address: '::1',
    family: 6,
  });

  await assert.rejects(
    () => resolveVettedAddress('127.0.0.1'),
    (error) => error instanceof OutboundError,
  );
  await assert.rejects(
    () => resolveVettedAddress('169.254.169.254', { allowLoopback: true }),
    (error) => error instanceof OutboundError,
  );
  await assert.rejects(
    () => resolveVettedAddress('10.0.0.1', { allowLoopback: true }),
    (error) => error instanceof OutboundError,
  );
});

test('resolveVettedAddress rejects DNS answers containing any blocked address', async (t) => {
  t.mock.method(dns.promises, 'lookup', async () => [
    { address: '93.184.216.34', family: 4 },
    { address: '10.0.0.1', family: 4 },
  ]);
  await assert.rejects(
    () => resolveVettedAddress('mixed.example'),
    (error) => error instanceof OutboundError && /blocked address/.test(error.message),
  );
});

test('resolveVettedAddress pins a public answer', async (t) => {
  t.mock.method(dns.promises, 'lookup', async () => [
    { address: '2606:4700:4700::1111', family: 6 },
    { address: '93.184.216.34', family: 4 },
  ]);
  // IPv4 is preferred when both families are available so loopback-style
  // servers and dual-stack hosts behave predictably.
  assert.deepEqual(await resolveVettedAddress('public.example'), {
    address: '93.184.216.34',
    family: 4,
  });
});

test('createPinnedLookup implements both Node calling conventions', async () => {
  const lookup = createPinnedLookup('203.0.113.9', 4);

  const all = await new Promise((resolve, reject) => {
    lookup('example.com', { all: true, family: 0, hints: 0 }, (error, addresses) => {
      if (error) reject(error);
      else resolve(addresses);
    });
  });
  assert.deepEqual(all, [{ address: '203.0.113.9', family: 4 }]);

  const single = await new Promise((resolve, reject) => {
    lookup('example.com', { all: false, hints: 0 }, (error, address, family) => {
      if (error) reject(error);
      else resolve({ address, family });
    });
  });
  assert.deepEqual(single, { address: '203.0.113.9', family: 4 });

  const bare = await new Promise((resolve, reject) => {
    lookup('example.com', (error, address, family) => {
      if (error) reject(error);
      else resolve({ address, family });
    });
  });
  assert.deepEqual(bare, { address: '203.0.113.9', family: 4 });
});

test('literal loopback echo receives the secret and redacts it from the body', async (t) => {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ authorization: req.headers.authorization }));
  });
  const port = await listen(server);
  t.after(() => close(server));

  const secret = 'loopback-secret-value';
  const result = await performSecretRequest({
    url: `http://127.0.0.1:${port}/echo`,
    secretValue: secret,
  });
  assert.equal(result.status, 200);
  assert.equal(result.truncated, false);
  assert.equal(JSON.stringify(result).includes(secret), false);
  assert.match(result.body, /\[REDACTED\]/);
});

test('private and metadata literal addresses are rejected before connect', async () => {
  for (const url of [
    'http://169.254.169.254/',
    'http://10.0.0.1/',
    'https://169.254.169.254/',
    'https://10.0.0.1/',
  ]) {
    await assert.rejects(
      () => performSecretRequest({ url, secretValue: 'x' }),
      (error) => error instanceof OutboundError,
      url,
    );
  }
});

test('a hostname resolving to a private address is rejected (simulated rebinding)', async (t) => {
  t.mock.method(dns.promises, 'lookup', async () => [{ address: '10.0.0.1', family: 4 }]);
  await assert.rejects(
    () => performSecretRequest({ url: 'https://rebind.example/', secretValue: 'x' }),
    (error) => error instanceof OutboundError,
  );
});

test('the pinned lookup serves autoSelectFamily on and off', async (t) => {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  });
  const port = await listen(server);
  t.after(() => close(server));
  t.mock.method(dns.promises, 'lookup', async () => [{ address: '127.0.0.1', family: 4 }]);

  for (const autoSelectFamily of [true, false]) {
    const result = await performSecretRequest({
      url: `http://localhost:${port}/`,
      secretValue: 'x',
      autoSelectFamily,
    });
    assert.equal(result.status, 200, `autoSelectFamily=${autoSelectFamily}`);
    assert.equal(result.body, 'ok');
  }
});

test('forbidden headers remain rejected', async () => {
  await assert.rejects(
    () =>
      performSecretRequest({
        url: 'https://example.com/',
        secretValue: 'x',
        headers: { Host: 'evil.example' },
      }),
    /not allowed/,
  );
  await assert.rejects(
    () =>
      performSecretRequest({
        url: 'https://example.com/',
        secretValue: 'x',
        secretHeaderName: 'host',
      }),
    /cannot carry the secret/,
  );

  for (const name of ['Content-Length', 'Proxy-Authorization', 'Proxy-Connection']) {
    await assert.rejects(
      () =>
        performSecretRequest({
          url: 'https://example.com/',
          secretValue: 'x',
          headers: { [name]: 'x' },
        }),
      /not allowed/,
      name,
    );
    await assert.rejects(
      () =>
        performSecretRequest({
          url: 'https://example.com/',
          secretValue: 'x',
          secretHeaderName: name.toLowerCase(),
        }),
      /cannot carry the secret/,
      name,
    );
  }
});

test('redirects are returned as-is and never followed', async (t) => {
  let followed = 0;
  const sink = http.createServer((req, res) => {
    followed += 1;
    res.end('followed');
  });
  const sinkPort = await listen(sink);
  t.after(() => close(sink));

  const redirector = http.createServer((req, res) => {
    res.writeHead(302, { Location: `http://127.0.0.1:${sinkPort}/next` });
    res.end('redirect');
  });
  const redirectPort = await listen(redirector);
  t.after(() => close(redirector));

  const result = await performSecretRequest({
    url: `http://127.0.0.1:${redirectPort}/start`,
    secretValue: 'x',
  });
  assert.equal(result.status, 302);
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(followed, 0);
});

test('an oversized response is truncated, destroyed, and resolved promptly', async (t) => {
  let closed = false;
  let timer;
  const server = http.createServer((req, res) => {
    req.on('error', () => {});
    res.on('error', () => {});
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    const chunk = Buffer.alloc(16 * 1024, 0x61);
    timer = setInterval(() => {
      try {
        res.write(chunk);
      } catch {
        // The client destroys the socket at the cap; ignore the write failure.
      }
    }, 1);
    res.on('close', () => {
      closed = true;
      clearInterval(timer);
    });
  });
  const port = await listen(server);
  t.after(async () => {
    clearInterval(timer);
    await close(server);
  });

  const started = Date.now();
  const result = await performSecretRequest({
    url: `http://127.0.0.1:${port}/big`,
    secretValue: 'x',
    timeoutMs: 5000,
  });
  assert.equal(result.truncated, true);
  assert.ok(Buffer.byteLength(result.body, 'utf8') <= 64 * 1024);
  assert.ok(Date.now() - started < 3000, 'should not drain the whole stream');

  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(closed, true, 'the client should destroy the response socket');
});
