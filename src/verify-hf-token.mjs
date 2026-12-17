import fs from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

import { daemonRequest } from './daemon-client.mjs';

export const HF_WHOAMI_URL = 'https://huggingface.co/api/whoami-v2';
export const HF_SECRET_NAME = 'HF_TOKEN';

const USAGE = `Usage: node src/verify-hf-token.mjs [--token-file <path>]

Calls GET ${HF_WHOAMI_URL} through the local BaseVault daemon using
POST /mcp-api/use with the global ${HF_SECRET_NAME} secret. Prints the HTTP
status, Hugging Face username, account type, and org names only. Never prints
the agent token or the Hugging Face token.

Agent token source:
  SECRETS_AGENT_TOKEN   environment variable (preferred inside a harness)
  --token-file <path>   strict 0600 file (no group/world permissions)
`;

/**
 * Formats only the fields needed to verify the token. It never returns the
 * raw response body, so unrelated identity fields or echoed values stay out of
 * terminal output and logs.
 */
export function summarizeWhoami(status, bodyText, statusText = '') {
  const suffix = statusText ? ` ${statusText}` : '';
  const lines = [`HTTP ${status}${suffix}`];
  if (status !== 200) return lines.join('\n');

  let data;
  try {
    data = JSON.parse(bodyText);
  } catch {
    lines.push('Response was not valid JSON.');
    return lines.join('\n');
  }

  const username = typeof data?.name === 'string' && data.name ? data.name : '(unknown)';
  const accountType = typeof data?.type === 'string' && data.type ? data.type : '(unknown)';
  const orgNames = Array.isArray(data?.orgs)
    ? data.orgs
        .map((org) => (typeof org === 'string' ? org : org?.name))
        .filter((name) => typeof name === 'string' && name.length > 0)
    : [];

  lines.push(`username: ${username}`);
  lines.push(`account type: ${accountType}`);
  lines.push(`orgs: ${orgNames.length > 0 ? orgNames.join(', ') : '(none)'}`);
  return lines.join('\n');
}

async function readAgentToken(argv) {
  const envToken = process.env.SECRETS_AGENT_TOKEN;
  if (typeof envToken === 'string' && envToken.trim().length > 0) {
    return envToken.trim();
  }

  const index = argv.indexOf('--token-file');
  if (index === -1) {
    throw new Error(
      'Set SECRETS_AGENT_TOKEN or pass --token-file <path> (mode 0600). Never pass a token as a command-line argument.',
    );
  }
  const file = argv[index + 1];
  if (!file) throw new Error('--token-file requires a path.');

  let handle = null;
  try {
    handle = await fs.open(file, 'r');
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error(`Token path ${file} is not a regular file.`);
    if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) {
      const mode = `0${(stat.mode & 0o777).toString(8).padStart(3, '0')}`;
      throw new Error(
        `Refusing to read token file ${file} with mode ${mode}; set permissions to 0600 (chmod 600 ${file}).`,
      );
    }
    const token = (await handle.readFile('utf8')).trim();
    if (!token) throw new Error('Token file is empty.');
    return token;
  } catch (error) {
    if (
      error?.message?.startsWith('Refusing to read token file') ||
      error?.message?.startsWith('Token path ') ||
      error?.message === 'Token file is empty.'
    ) {
      throw error;
    }
    throw new Error(`Cannot read the token file ${file}.`);
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

export async function main(argv = process.argv.slice(2)) {
  if (argv.includes('--help') || argv.includes('-h')) {
    process.stdout.write(USAGE);
    return 0;
  }

  const agentToken = await readAgentToken(argv);
  // project: null requests Global-only resolution. This proves HF_TOKEN is a
  // Global secret, not one locked to a single project.
  const result = await daemonRequest('/mcp-api/use', {
    method: 'POST',
    body: {
      project: null,
      name: HF_SECRET_NAME,
      url: HF_WHOAMI_URL,
      method: 'GET',
    },
    timeoutMs: 30000,
    agentToken,
  });

  const status = Number.isInteger(result?.status) ? result.status : 0;
  process.stdout.write(
    `${summarizeWhoami(status, result?.body ?? '', result?.statusText ?? '')}\n`,
  );
  return status === 200 ? 0 : 1;
}

const invokedPath = process.argv[1]
  ? pathToFileURL(path.resolve(process.argv[1])).href
  : null;

if (invokedPath === import.meta.url) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error) => {
      process.stderr.write(`${error?.message || 'Hugging Face token verification failed.'}\n`);
      process.exitCode = 1;
    });
}
