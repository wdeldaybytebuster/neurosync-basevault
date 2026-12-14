import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

/** State lives outside the code directory: ~/.local/state/secrets-manager by default. */
export function defaultDataDir() {
  if (process.env.SECRETS_DATA_DIR) return path.resolve(process.env.SECRETS_DATA_DIR);
  const stateHome = process.env.XDG_STATE_HOME || path.join(os.homedir(), '.local', 'state');
  return path.join(stateHome, 'secrets-manager');
}

export async function ensureDataDir(dir = defaultDataDir()) {
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  await fs.chmod(dir, 0o700).catch(() => {});
  return dir;
}

export function vaultPath(dir = defaultDataDir()) {
  return path.join(dir, 'vault.json');
}

export function usagePath(dir = defaultDataDir()) {
  return path.join(dir, 'usage.json');
}

export function discoveryPath(dir = defaultDataDir()) {
  return path.join(dir, 'daemon.json');
}

export function lockPath(dir = defaultDataDir()) {
  return path.join(dir, 'daemon.lock');
}

export function auditPath(dir = defaultDataDir()) {
  return path.join(dir, 'audit.log');
}
