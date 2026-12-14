import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { atomicWrite, fsyncDir } from '../src/fsutil.mjs';

async function makeDir(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'secrets-fsutil-test-'));
  t.after(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });
  return dir;
}

test('atomicWrite replaces content with 0600 and leaves no temporary file', async (t) => {
  const dir = await makeDir(t);
  const file = path.join(dir, 'vault.json');
  await fs.writeFile(file, 'old contents', { mode: 0o644 });

  await atomicWrite(file, JSON.stringify({ version: 2 }));

  assert.equal(await fs.readFile(file, 'utf8'), '{"version":2}');
  assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
  const entries = await fs.readdir(dir);
  assert.deepEqual(entries, ['vault.json']);
});

test('atomicWrite accepts buffers and an explicit mode, and fsyncDir is safe', async (t) => {
  const dir = await makeDir(t);
  const file = path.join(dir, 'backup.bin');

  await atomicWrite(file, Buffer.from([1, 2, 3, 4]), { mode: 0o640 });
  assert.deepEqual(await fs.readFile(file), Buffer.from([1, 2, 3, 4]));
  assert.equal((await fs.stat(file)).mode & 0o777, 0o640);

  await fsyncDir(dir);
  // A missing directory is a real error; unsupported fsync errno values are the
  // only ones the helper deliberately swallows.
  await assert.rejects(fsyncDir(path.join(dir, 'missing')), (error) => error.code === 'ENOENT');
});
