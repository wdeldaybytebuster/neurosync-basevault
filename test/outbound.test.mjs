import assert from 'node:assert/strict';
import dns from 'node:dns';
import http from 'node:http';
import test from 'node:test';

import {
  MAX_REQUEST_SECRETS,
  OutboundError,
  buildRedactionNeedles,
  createPinnedLookup,
  isBlockedAddress,
  performSecretRequest,
  prepareSecretRequestSpec,
  renderBodyTemplate,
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

test('multi-secret application/x-www-form-urlencoded body injection sends encoded form fields without an Authorization header', async (t) => {
  let receivedHeaders = null;
  let receivedBody = '';
  const server = http.createServer((req, res) => {
    receivedHeaders = req.headers;
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedBody = Buffer.concat(chunks).toString('utf8');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ access_token: 'fresh-access-token', ok: true }));
    });
  });
  const port = await listen(server);
  t.after(() => close(server));

  const clientId = 'client-id-123';
  const clientSecret = 'sec&ret=value+with/chars%20\r\n';
  const refreshToken = '1//refresh+token=xyz&scope=all';

  const result = await performSecretRequest({
    url: `http://127.0.0.1:${port}/token`,
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    secretHeaderName: null,
    secretValue: null,
    bodyTemplate:
      'grant_type=refresh_token&client_id={{client_id}}&client_secret={{client_secret}}&refresh_token={{refresh_token}}',
    bodySecrets: [
      { name: 'OAUTH_CLIENT_ID', placeholder: '{{client_id}}', value: clientId },
      { name: 'OAUTH_CLIENT_SECRET', placeholder: '{{client_secret}}', value: clientSecret },
      { name: 'OAUTH_REFRESH_TOKEN', placeholder: '{{refresh_token}}', value: refreshToken },
    ],
  });

  assert.equal(result.status, 200);
  assert.equal(receivedHeaders.authorization, undefined);
  assert.equal(receivedBody.includes(clientSecret), false);
  const parsed = new URLSearchParams(receivedBody);
  assert.deepEqual(Array.from(parsed.keys()), [
    'grant_type',
    'client_id',
    'client_secret',
    'refresh_token',
  ]);
  assert.equal(parsed.get('grant_type'), 'refresh_token');
  assert.equal(parsed.get('client_id'), clientId);
  assert.equal(parsed.get('client_secret'), clientSecret);
  assert.equal(parsed.get('refresh_token'), refreshToken);
});

test('form smuggling, JSON smuggling, and single-pass anti-double-expansion defenses hold', async (t) => {
  const capturedBodies = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      capturedBodies.push({
        contentType: req.headers['content-type'],
        raw: Buffer.concat(chunks).toString('utf8'),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  const port = await listen(server);
  t.after(() => close(server));

  // Secret A contains {{secret_b}}: single-pass substitution must never expand it into Secret B.
  const secretA = '{{secret_b}}&admin=true&role=super';
  const secretB = 'REAL_SECRET_B_DO_NOT_LEAK';
  await performSecretRequest({
    url: `http://127.0.0.1:${port}/form`,
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8' },
    secretHeaderName: null,
    secretValue: null,
    bodyTemplate: 'a={{secret_a}}&b={{secret_b}}',
    bodySecrets: [
      { name: 'A', placeholder: '{{secret_a}}', value: secretA },
      { name: 'B', placeholder: '{{secret_b}}', value: secretB },
    ],
  });
  const formParams = new URLSearchParams(capturedBodies[0].raw);
  assert.deepEqual(Array.from(formParams.keys()), ['a', 'b']);
  assert.equal(formParams.get('a'), secretA);
  assert.equal(formParams.get('b'), secretB);

  // JSON smuggling + nested braces: quotes, backslashes, and newlines inside secret must be escaped.
  const jsonSmuggle = 'abc", "admin": true, "x": "\\\n{{second}}';
  const second = 'SECOND_VALUE';
  await performSecretRequest({
    url: `http://127.0.0.1:${port}/json`,
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    secretHeaderName: null,
    secretValue: null,
    bodyTemplate: '{"nested":{"first":"{{first}}","second":"{{second}}"}}',
    bodySecrets: [
      { name: 'FIRST', placeholder: '{{first}}', value: jsonSmuggle },
      { name: 'SECOND', placeholder: '{{second}}', value: second },
    ],
  });
  const parsedJson = JSON.parse(capturedBodies[1].raw);
  assert.deepEqual(Object.keys(parsedJson.nested), ['first', 'second']);
  assert.equal(parsedJson.nested.first, jsonSmuggle);
  assert.equal(parsedJson.nested.second, second);
  assert.equal(parsedJson.nested.admin, undefined);
});

test('prepareSecretRequestSpec and renderBodyTemplate reject malformed, unresolved, duplicate-CT, and oversized templates', () => {
  // Missing Content-Type
  assert.throws(
    () =>
      prepareSecretRequestSpec({
        url: 'https://example.com/token',
        method: 'POST',
        bodyTemplate: 'a={{a}}',
        secrets: [{ name: 'A', placeholder: '{{a}}' }],
      }),
    (err) => err instanceof OutboundError && err.code === 'INVALID_CONTENT_TYPE',
  );

  // Case-insensitive duplicate Content-Type smuggling
  assert.throws(
    () =>
      prepareSecretRequestSpec({
        url: 'https://example.com/token',
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'content-type': 'text/plain',
        },
        bodyTemplate: '{"a":"{{a}}"}',
        secrets: [{ name: 'A', placeholder: '{{a}}' }],
      }),
    (err) => err instanceof OutboundError && err.code === 'INVALID_CONTENT_TYPE',
  );

  // Unsupported Content-Type or non-UTF-8 charset
  for (const ct of ['text/plain', 'multipart/form-data', 'application/json; charset=utf-16']) {
    assert.throws(
      () =>
        prepareSecretRequestSpec({
          url: 'https://example.com/token',
          method: 'POST',
          headers: { 'Content-Type': ct },
          bodyTemplate: 'a={{a}}',
          secrets: [{ name: 'A', placeholder: '{{a}}' }],
        }),
      (err) => err instanceof OutboundError && err.code === 'UNSUPPORTED_CONTENT_TYPE',
      ct,
    );
  }

  // Unquoted JSON placeholder & invalid JSON
  for (const tpl of ['{"a": {{a}}}', '{"a":"{{a}}"']) {
    assert.throws(
      () =>
        prepareSecretRequestSpec({
          url: 'https://example.com/token',
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          bodyTemplate: tpl,
          secrets: [{ name: 'A', placeholder: '{{a}}' }],
        }),
      (err) => err instanceof OutboundError && err.code === 'INVALID_JSON_TEMPLATE',
      tpl,
    );
  }

  // Unresolved & malformed placeholders
  assert.throws(
    () =>
      prepareSecretRequestSpec({
        url: 'https://example.com/token',
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        bodyTemplate: 'a={{a}}&b={{unknown}}',
        secrets: [{ name: 'A', placeholder: '{{a}}' }],
      }),
    (err) => err instanceof OutboundError && err.code === 'UNRESOLVED_PLACEHOLDER',
  );
  for (const badTpl of ['a={{a}}&b={{unclosed', 'a={{outer{{a}}}}']) {
    assert.throws(
      () =>
        prepareSecretRequestSpec({
          url: 'https://example.com/token',
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          bodyTemplate: badTpl,
          secrets: [{ name: 'A', placeholder: '{{a}}' }],
        }),
      (err) => err instanceof OutboundError && err.code === 'MALFORMED_TEMPLATE',
      badTpl,
    );
  }

  // Unused declared placeholder
  assert.throws(
    () =>
      prepareSecretRequestSpec({
        url: 'https://example.com/token',
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        bodyTemplate: 'a={{a}}',
        secrets: [
          { name: 'A', placeholder: '{{a}}' },
          { name: 'B', placeholder: '{{b}}' },
        ],
      }),
    (err) => err instanceof OutboundError && err.code === 'UNRESOLVED_PLACEHOLDER',
  );

  // Mutually exclusive body + bodyTemplate, GET with bodyTemplate, headerName without header secret
  assert.throws(
    () =>
      prepareSecretRequestSpec({
        url: 'https://example.com/token',
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'raw=1',
        bodyTemplate: 'a={{a}}',
        secrets: [{ name: 'A', placeholder: '{{a}}' }],
      }),
    (err) => err instanceof OutboundError && err.code === 'INVALID_BODY_SPEC',
  );
  assert.throws(
    () =>
      prepareSecretRequestSpec({
        url: 'https://example.com/token',
        method: 'GET',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        bodyTemplate: 'a={{a}}',
        secrets: [{ name: 'A', placeholder: '{{a}}' }],
      }),
    (err) => err instanceof OutboundError && err.code === 'INVALID_BODY_SPEC',
  );
  assert.throws(
    () =>
      prepareSecretRequestSpec({
        url: 'https://example.com/token',
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        headerName: 'Authorization',
        bodyTemplate: 'a={{a}}',
        secrets: [{ name: 'A', placeholder: '{{a}}' }],
      }),
    (err) => err instanceof OutboundError && err.code === 'INVALID_BODY_SPEC',
  );

  // Max secrets cap (16)
  const seventeenSecrets = Array.from({ length: MAX_REQUEST_SECRETS + 1 }, (_, i) => ({
    name: `S_${i}`,
    placeholder: `{{s_${i}}}`,
  }));
  const seventeenTpl = seventeenSecrets.map((s, i) => `k${i}=${s.placeholder}`).join('&');
  assert.throws(
    () =>
      prepareSecretRequestSpec({
        url: 'https://example.com/token',
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        bodyTemplate: seventeenTpl,
        secrets: seventeenSecrets,
      }),
    (err) => err instanceof OutboundError && err.code === 'TOO_MANY_SECRETS',
  );

  // Post-substitution 64 KiB body cap
  assert.throws(
    () =>
      renderBodyTemplate({
        mediaType: 'application/x-www-form-urlencoded',
        bodyTemplate: 'k={{big}}',
        bodySecrets: [{ placeholder: '{{big}}', value: 'x'.repeat(65 * 1024) }],
      }),
    (err) => err instanceof OutboundError && /too large/i.test(err.message),
  );
});

test('multi-secret response redaction strips raw, URL-encoded, plus-encoded, and JSON-escaped variants on 200/400/500 echoes and combined header+body', async (t) => {
  let nextStatus = 400;
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const auth = req.headers['x-api-key'] || '';
      const echo = JSON.stringify({
        rawHeader: auth,
        rawBody: body,
        plusForm: new URLSearchParams([
          ['id', 'client id/1'],
          ['sec', 'sec+ret&="1"\\line'],
        ]).toString(),
        jsonEscaped: JSON.stringify('sec+ret&="1"\\line').slice(1, -1),
      });
      res.writeHead(nextStatus, `bad ${auth}`, {
        'Content-Type': `application/json; x-echo=${auth}`,
      });
      res.end(echo);
    });
  });
  const port = await listen(server);
  t.after(() => close(server));

  const headerSecret = 'hdr-token-999';
  const s1 = 'client id/1';
  const s2 = 'sec+ret&="1"\\line';
  const s3 = 'refresh!value*with space';
  const need = buildRedactionNeedles([headerSecret, s1, s2, s3]);
  assert.ok(need.includes(encodeURIComponent(s2)));
  assert.ok(need.includes(JSON.stringify(s2).slice(1, -1)));

  for (const status of [400, 500, 200]) {
    nextStatus = status;
    const result = await performSecretRequest({
      url: `http://127.0.0.1:${port}/combined`,
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      secretHeaderName: 'X-API-Key',
      secretValue: headerSecret,
      valuePrefix: '',
      bodyTemplate: 'id={{id}}&sec={{sec}}&ref={{ref}}',
      bodySecrets: [
        { name: 'ID', placeholder: '{{id}}', value: s1 },
        { name: 'SEC', placeholder: '{{sec}}', value: s2 },
        { name: 'REF', placeholder: '{{ref}}', value: s3 },
      ],
    });

    assert.equal(result.status, status);
    const serialized = JSON.stringify(result);
    for (const secret of [headerSecret, s1, s2, s3]) {
      assert.equal(serialized.includes(secret), false, `raw ${secret}`);
      assert.equal(serialized.includes(encodeURIComponent(secret)), false, `pct ${secret}`);
      assert.equal(
        serialized.includes(new URLSearchParams([['v', secret]]).toString().slice(2)),
        false,
        `form ${secret}`,
      );
      assert.equal(
        serialized.includes(JSON.stringify(secret).slice(1, -1)),
        false,
        `json ${secret}`,
      );
    }
    assert.match(result.body, /\[REDACTED\]/);
  }
});
