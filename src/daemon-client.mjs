import fs from 'node:fs/promises';

import { defaultDataDir, discoveryPath } from './paths.mjs';

export class DaemonUnavailableError extends Error {
  constructor(message) {
    super(message);
    this.name = 'DaemonUnavailableError';
  }
}

export const DAEMON_NOT_RUNNING_MESSAGE =
  'Vault unavailable: the Secrets daemon is not running. Run `Secrets` in a terminal to start it, then unlock the vault in the browser.';

/**
 * Reads the discovery file, returning null when it is missing or invalid.
 * Callers decide how to report that (the CLI reports exit 2; the MCP
 * client maps it to DaemonUnavailableError).
 */
export async function readDiscovery(dir = defaultDataDir()) {
  try {
    return JSON.parse(await fs.readFile(discoveryPath(dir), 'utf8'));
  } catch {
    return null;
  }
}

/**
 * Sends a request to the daemon using its discovery token for MCP-auth
 * requests. `agentToken` adds the `X-Secrets-Agent` header when set.
 */
export async function daemonRequest(
  pathname,
  { method = 'GET', body, timeoutMs = 30000, agentToken } = {},
) {
  const info = await readDiscovery();
  if (!info || !Number.isInteger(info.port) || typeof info.token !== 'string') {
    throw new DaemonUnavailableError(DAEMON_NOT_RUNNING_MESSAGE);
  }

  let response;
  try {
    response = await fetch(`http://127.0.0.1:${info.port}${pathname}`, {
      method,
      headers: {
        Authorization: `Bearer ${info.token}`,
        ...(agentToken ? { 'X-Secrets-Agent': agentToken } : {}),
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    if (error?.name === 'TimeoutError') {
      throw new Error('Secrets daemon did not respond in time.');
    }
    throw new DaemonUnavailableError(
      'Vault unavailable: the Secrets daemon is not reachable. Run `Secrets` in a terminal to start it.',
    );
  }

  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new Error(`Secrets daemon returned an unreadable response (${response.status}).`);
  }

  if (!response.ok) {
    const message =
      typeof payload?.error === 'string'
        ? payload.error
        : `Secrets daemon request failed (${response.status}).`;
    throw new Error(message);
  }
  return payload;
}
