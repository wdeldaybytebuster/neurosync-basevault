import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

/**
 * Directory fsync is meaningful on POSIX filesystems that support it, but
 * several platforms and filesystems answer with EINVAL/EPERM (or cannot open a
 * directory at all). A durable rename is still the best available guarantee
 * there, so those responses are ignored instead of failing the write.
 */
const IGNORED_DIR_FSYNC_CODES = new Set(['EINVAL', 'EPERM', 'ENOTSUP', 'EISDIR']);

export async function fsyncDir(dirPath) {
  let handle = null;
  try {
    handle = await fs.open(dirPath, 'r');
    await handle.sync();
  } catch (error) {
    if (!IGNORED_DIR_FSYNC_CODES.has(error?.code)) throw error;
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

/**
 * Writes `content` to a temporary file in the destination directory, fsyncs
 * the data, atomically renames it over `filePath`, and then fsyncs the parent
 * directory so the rename itself survives a crash.
 *
 * The temporary file is created exclusively with `mode` (0600 by default), so
 * a partially written file is never visible at the destination path.
 */
export async function atomicWrite(filePath, content, { mode = 0o600 } = {}) {
  const dir = path.dirname(filePath);
  const tmp = path.join(
    dir,
    `.${path.basename(filePath)}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`,
  );

  let handle = null;
  try {
    handle = await fs.open(tmp, 'wx', mode);
    await handle.writeFile(content);
    await handle.chmod(mode);
    await handle.sync();
    await handle.close();
    handle = null;
    await fs.rename(tmp, filePath);
  } catch (error) {
    if (handle) await handle.close().catch(() => {});
    await fs.unlink(tmp).catch(() => {});
    throw error;
  }

  await fsyncDir(dir);
}
