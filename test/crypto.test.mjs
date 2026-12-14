import assert from 'node:assert/strict';
import test from 'node:test';

import {
  MAX_SCRYPT_MAXMEM,
  assertSupportedKdf,
  canonicalJson,
  computeMetaMac,
  createMasterKey,
  decrypt,
  deriveKeyCodeKey,
  deriveMetaKey,
  derivePassphraseKey,
  encrypt,
  generateAgentToken,
  generateKeyCode,
  generateSalt,
  hashToken,
  normalizeKeyCode,
  parseAgentToken,
  scryptRequiredMemory,
  unwrapMasterKey,
  validateKeyCodeInput,
  verifyMetaMac,
  wrapMasterKey,
} from '../src/crypto.mjs';

const TEST_KDF = Object.freeze({
  type: 'scrypt',
  N: 16384,
  r: 8,
  p: 1,
  keylen: 32,
  maxmem: 64 * 1024 * 1024,
});

test('AES-256-GCM round-trips and uses a fresh nonce every time', () => {
  const key = createMasterKey();
  const first = encrypt(key, 'correct-horse-battery-staple', 'vault:test:aad');
  const second = encrypt(key, 'correct-horse-battery-staple', 'vault:test:aad');

  assert.equal(first.alg, 'aes-256-gcm');
  assert.equal(Buffer.from(first.nonce, 'base64').length, 12);
  assert.notEqual(first.nonce, second.nonce);
  assert.equal(decrypt(key, first, 'vault:test:aad'), 'correct-horse-battery-staple');
  assert.equal(decrypt(key, second, 'vault:test:aad'), 'correct-horse-battery-staple');
});

test('wrong key and tampered ciphertext are rejected', () => {
  const key = createMasterKey();
  const otherKey = createMasterKey();
  const record = encrypt(key, 'plaintext', 'aad');

  assert.throws(() => decrypt(otherKey, record, 'aad'));
  assert.throws(() => decrypt(key, record, 'different-aad'));

  const tamperedBytes = Buffer.from(record.ciphertext, 'base64');
  tamperedBytes[0] ^= 0x01;
  const tampered = { ...record, ciphertext: tamperedBytes.toString('base64') };
  assert.throws(() => decrypt(key, tampered, 'aad'));
});

test('passphrase derivation is deterministic and salt-dependent', async () => {
  const salt = generateSalt(16);
  const first = await derivePassphraseKey('a long passphrase for tests', salt, TEST_KDF);
  const second = await derivePassphraseKey('a long passphrase for tests', salt, TEST_KDF);
  const differentSalt = await derivePassphraseKey(
    'a long passphrase for tests',
    generateSalt(16),
    TEST_KDF,
  );

  assert.deepEqual(first, second);
  assert.equal(first.length, 32);
  assert.notDeepEqual(first, differentSalt);
});

test('key codes wrap and unwrap the master key; wrong codes fail', () => {
  const keyCode = generateKeyCode();
  assert.match(keyCode, /^SVK1-(?:[0-9A-HJKMNP-TV-Z]{4}-){12}[0-9A-HJKMNP-TV-Z]{4}$/);

  const salt = generateSalt(16);
  const masterKey = createMasterKey();
  const wrapped = wrapMasterKey(deriveKeyCodeKey(keyCode, salt), masterKey, 'master');

  const unwrapped = unwrapMasterKey(
    deriveKeyCodeKey(keyCode.toLowerCase().replace(/-/g, ' '), salt),
    wrapped,
    'master',
  );
  assert.deepEqual(unwrapped, masterKey);

  assert.throws(
    () => unwrapMasterKey(deriveKeyCodeKey(generateKeyCode(), salt), wrapped, 'master'),
    /INVALID_CREDENTIAL/,
  );
  assert.throws(
    () => unwrapMasterKey(deriveKeyCodeKey(keyCode, salt), wrapped, 'other-aad'),
    /INVALID_CREDENTIAL/,
  );
});

test('key-code normalization tolerates spacing, case, and look-alikes', () => {
  assert.equal(normalizeKeyCode('svk1-abcd efgh'), 'SVK1ABCDEFGH');
  assert.equal(normalizeKeyCode('SVK1 O0IL'), 'SVK10011');
});

test('key-code validation names U and rejects other non-Crockford characters', () => {
  assert.throws(
    () => validateKeyCodeInput('SVK1-UUUU-UUUU'),
    (error) => error.code === 'VALIDATION' && /U is excluded/.test(error.message),
  );
  assert.throws(
    () => validateKeyCodeInput('SVK1-A!BC'),
    (error) =>
      error.code === 'VALIDATION' && /Invalid key-code character/.test(error.message),
  );
  assert.throws(
    () => validateKeyCodeInput('   '),
    (error) => error.code === 'VALIDATION',
  );
  // Spaces and dashes remain acceptable and are stripped.
  assert.equal(validateKeyCodeInput('SVK1-abcd efgh'), 'SVK1ABCDEFGH');
});

test('canonical JSON sorts object keys, preserves array order, and is stable', () => {
  assert.equal(canonicalJson({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.equal(canonicalJson([3, 1, 2]), '[3,1,2]');
  assert.equal(canonicalJson({ z: [{ b: 1, a: 2 }] }), '{"z":[{"a":2,"b":1}]}');
  assert.equal(canonicalJson('text'), '"text"');
  assert.equal(canonicalJson(null), 'null');
  assert.equal(canonicalJson(42), '42');
  assert.equal(canonicalJson(true), 'true');
  // Key order in the input must not change the output.
  assert.equal(
    canonicalJson({ projects: [], secrets: [{ id: '1' }], settings: {} }),
    canonicalJson({ settings: {}, secrets: [{ id: '1' }], projects: [] }),
  );
});

test('metadata MACs are vault-bound, deterministic, and tamper-evident', () => {
  const masterKey = createMasterKey();
  const metaKey = deriveMetaKey(masterKey, 'vault-a');
  const meta = { schemaVersion: 2, projects: [], secrets: [], agents: [], settings: {} };

  assert.deepEqual(deriveMetaKey(masterKey, 'vault-a'), metaKey);
  assert.notDeepEqual(deriveMetaKey(masterKey, 'vault-b'), metaKey);
  assert.throws(() => deriveMetaKey(Buffer.alloc(16), 'vault-a'));

  const mac = computeMetaMac(metaKey, meta);
  const record = { alg: 'hmac-sha256', v: 1, mac };
  assert.equal(verifyMetaMac(metaKey, meta, record), true);

  assert.equal(
    verifyMetaMac(metaKey, { ...meta, settings: { tampered: true } }, record),
    false,
  );
  assert.equal(verifyMetaMac(deriveMetaKey(masterKey, 'vault-b'), meta, record), false);
  assert.equal(verifyMetaMac(metaKey, meta, { alg: 'hmac-sha256', v: 1, mac: 'AAAA' }), false);
  assert.equal(verifyMetaMac(metaKey, meta, null), false);
});

test('agent tokens expose only a token id and a hash of the secret', () => {
  const { token, tokenId, tokenHash } = generateAgentToken();
  assert.match(token, /^sva_[0-9a-f]{16}_[A-Za-z0-9_-]{20,}$/);
  const parsed = parseAgentToken(token);
  assert.equal(parsed.tokenId, tokenId);
  assert.equal(hashToken(parsed.secret), tokenHash);
  assert.equal(Buffer.from(tokenHash, 'base64').length, 32);

  const same = generateAgentToken();
  assert.notEqual(same.token, token);
  assert.notEqual(same.tokenId, tokenId);

  assert.equal(parseAgentToken('nope'), null);
  assert.equal(parseAgentToken('sva_short_secret'), null);
  assert.equal(parseAgentToken(null), null);
  assert.equal(parseAgentToken(` ${token} `).tokenId, tokenId);
});

test('R7: every KDF configuration accepted by assertSupportedKdf derives keys under maxmem', async () => {
  const salt = generateSalt(16);
  const validCases = [
    { type: 'scrypt', N: 16384, r: 8, p: 1, keylen: 32 },
    { type: 'scrypt', N: 65536, r: 8, p: 1, keylen: 32 },
    { type: 'scrypt', N: 65536, r: 8, p: 1, keylen: 32, maxmem: 1024 },
    { type: 'scrypt', N: 32768, r: 16, p: 4, keylen: 32 },
  ];
  for (const params of validCases) {
    assertSupportedKdf(params);
    assert.ok(scryptRequiredMemory(params.N, params.r, params.p) <= MAX_SCRYPT_MAXMEM);
    const derived = await derivePassphraseKey('kdf alignment passphrase', salt, params);
    assert.equal(derived.length, 32);
  }

  for (const bad of [
    { type: 'scrypt', N: 131072, r: 8, p: 1, keylen: 32 },
    { type: 'scrypt', N: 262144, r: 8, p: 1, keylen: 32 },
    { type: 'scrypt', N: 65536, r: 16, p: 1, keylen: 32 },
  ]) {
    assert.throws(() => assertSupportedKdf(bad));
    await assert.rejects(() => derivePassphraseKey('kdf alignment passphrase', salt, bad));
  }
});
