import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

const { promises: dnsPromises } = dns;

const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']);
const FORBIDDEN_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'proxy-authorization',
  'proxy-connection',
]);
const HEADER_NAME_PATTERN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const USER_AGENT = 'neurosync-basevault/3.1.0';
const MAX_REQUEST_BODY_BYTES = 64 * 1024;
const MAX_RESPONSE_BYTES = 64 * 1024;
const DEFAULT_TIMEOUT_MS = 15000;

export class OutboundError extends Error {
  constructor(message) {
    super(message);
    this.name = 'OutboundError';
    this.code = 'OUTBOUND';
  }
}

function stripBrackets(hostname) {
  return String(hostname ?? '')
    .replace(/^\[|\]$/g, '')
    .toLowerCase();
}

function parseIpv4(address) {
  const parts = String(address).split('.').map(Number);
  if (parts.length !== 4) return null;
  if (parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return parts;
}

function ipv6Bytes(address) {
  let text = String(address).trim().toLowerCase();
  const zone = text.indexOf('%');
  if (zone !== -1) text = text.slice(0, zone);

  // Expand a dotted-quad tail (::ffff:127.0.0.1) into two hextets first.
  if (text.includes('.')) {
    const lastColon = text.lastIndexOf(':');
    const dotted = text.slice(lastColon + 1);
    const parts = parseIpv4(dotted);
    if (!parts) return null;
    const high = ((parts[0] << 8) | parts[1]).toString(16);
    const low = ((parts[2] << 8) | parts[3]).toString(16);
    text = `${text.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (head.length + tail.length);
  if (halves.length === 1) {
    if (head.length !== 8) return null;
  } else if (missing < 0) {
    return null;
  }

  const hextets = [...head, ...Array(Math.max(0, missing)).fill('0'), ...tail];
  if (hextets.length !== 8) return null;

  const bytes = new Uint8Array(16);
  for (let index = 0; index < 8; index += 1) {
    const value = Number.parseInt(hextets[index] || '0', 16);
    if (!Number.isInteger(value) || value < 0 || value > 0xffff) return null;
    bytes[index * 2] = value >> 8;
    bytes[index * 2 + 1] = value & 0xff;
  }
  return bytes;
}

function isMappedV6(bytes) {
  for (let index = 0; index < 10; index += 1) {
    if (bytes[index] !== 0) return false;
  }
  return bytes[10] === 0xff && bytes[11] === 0xff;
}

function isLoopbackV4(parts) {
  return parts[0] === 127;
}

function isBlockedV4(parts) {
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local/metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

function isBlockedV6(bytes) {
  if (isMappedV6(bytes)) {
    return isBlockedV4([bytes[12], bytes[13], bytes[14], bytes[15]]);
  }
  const allZero = bytes.every((byte) => byte === 0);
  if (allZero) return true; // ::
  const isLoopback =
    bytes.slice(0, 15).every((byte) => byte === 0) && bytes[15] === 1;
  if (isLoopback) return true; // ::1
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return true; // fe80::/10
  if ((bytes[0] & 0xfe) === 0xfc) return true; // fc00::/7 (ULA)
  if (bytes[0] === 0xff) return true; // ff00::/8 (multicast)
  return false;
}

function isLoopbackAddress(address) {
  const host = stripBrackets(address);
  const family = net.isIP(host);
  if (family === 4) {
    const parts = parseIpv4(host);
    return Boolean(parts) && isLoopbackV4(parts);
  }
  if (family === 6) {
    const bytes = ipv6Bytes(host);
    if (!bytes) return false;
    if (isMappedV6(bytes)) return isLoopbackV4([bytes[12], bytes[13], bytes[14], bytes[15]]);
    return bytes.slice(0, 15).every((byte) => byte === 0) && bytes[15] === 1;
  }
  return false;
}

/**
 * Classifies an IP address as unsafe to connect to. Loopback is included in the
 * blocked set; `resolveVettedAddress` is the only place that may relax it, and
 * only for an explicit literal loopback host.
 */
export function isBlockedAddress(address) {
  const host = stripBrackets(address);
  const family = net.isIP(host);
  if (family === 4) {
    const parts = parseIpv4(host);
    return parts ? isBlockedV4(parts) : true;
  }
  if (family === 6) {
    const bytes = ipv6Bytes(host);
    return bytes ? isBlockedV6(bytes) : true;
  }
  return true;
}

/** True only for the literal loopback forms: 127/8, ::1, and localhost. */
export function isLiteralLoopback(hostname) {
  const host = stripBrackets(hostname);
  if (host === 'localhost') return true;
  const family = net.isIP(host);
  if (family === 4) {
    const parts = parseIpv4(host);
    return Boolean(parts) && isLoopbackV4(parts);
  }
  if (family === 6) {
    const bytes = ipv6Bytes(host);
    if (!bytes) return false;
    return bytes.slice(0, 15).every((byte) => byte === 0) && bytes[15] === 1;
  }
  return false;
}

/**
 * Resolves a hostname and returns exactly one vetted address. Every answer is
 * checked; a single blocked address fails the whole lookup, which stops DNS
 * rebinding. The result is intended to be pinned via `createPinnedLookup`.
 */
export async function resolveVettedAddress(hostname, { allowLoopback = false } = {}) {
  const host = stripBrackets(hostname);
  if (!host) throw new OutboundError('The remote host is missing.');

  const literalLoopback = isLiteralLoopback(host);
  const literalFamily = net.isIP(host);
  let records;

  if (literalFamily) {
    records = [{ address: host, family: literalFamily }];
  } else {
    let resolved;
    try {
      resolved = await dnsPromises.lookup(host, { all: true, verbatim: true });
    } catch {
      throw new OutboundError(`The host "${host}" could not be resolved.`);
    }
    if (!Array.isArray(resolved) || resolved.length === 0) {
      throw new OutboundError(`The host "${host}" did not resolve to any address.`);
    }
    records = resolved.map((record) => ({
      address: record.address,
      family: record.family || net.isIP(record.address),
    }));
  }

  const permitsLoopback = allowLoopback && literalLoopback;
  for (const record of records) {
    const loopback = isLoopbackAddress(record.address);
    if (isBlockedAddress(record.address)) {
      if (!(permitsLoopback && loopback)) {
        throw new OutboundError(`The host "${host}" resolves to a blocked address.`);
      }
    } else if (permitsLoopback && !loopback) {
      // A loopback literal must not resolve outside loopback (DNS poisoning).
      throw new OutboundError(`The host "${host}" resolved outside loopback.`);
    }
  }

  const chosen = records.find((record) => (record.family || net.isIP(record.address)) === 4) || records[0];
  return { address: chosen.address, family: chosen.family || net.isIP(chosen.address) };
}

/**
 * Builds the custom lookup callback Node's net/http stack uses in place of a
 * fresh DNS query. Node 24 calls this in two shapes (`options.all` and single
 * address); both are implemented so `autoSelectFamily` on or off cannot
 * re-resolve the pinned address.
 */
export function createPinnedLookup(address, family) {
  return function pinnedLookup(hostname, options, callback) {
    let opts = options;
    let cb = callback;
    if (typeof options === 'function') {
      cb = options;
      opts = {};
    }
    if (typeof cb !== 'function') return;
    if (opts && opts.all) {
      cb(null, [{ address, family }]);
      return;
    }
    cb(null, address, family);
  };
}

export function validateOutboundUrl(raw) {
  let url;
  try {
    url = new URL(String(raw));
  } catch {
    throw new OutboundError('The URL is invalid.');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new OutboundError('Only http and https URLs are supported.');
  }
  if (url.username || url.password) {
    throw new OutboundError('Credentials in URLs are not allowed.');
  }
  if (url.protocol === 'http:' && !isLiteralLoopback(url.hostname)) {
    throw new OutboundError('Plain http is only allowed for loopback addresses; use https.');
  }
  return url;
}

function redact(text, secret) {
  if (!secret) return text;
  return text.split(secret).join('[REDACTED]');
}

/**
 * Performs an HTTP(S) request with a decrypted secret injected into one
 * header. The secret is never returned in the result; matching text in the
 * response body is redacted as a best-effort guard against echo endpoints.
 */
export async function performSecretRequest({
  url,
  method = 'GET',
  headers = {},
  body,
  secretHeaderName = 'Authorization',
  secretValue,
  valuePrefix = 'Bearer ',
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxResponseBytes = MAX_RESPONSE_BYTES,
  autoSelectFamily,
}) {
  const target = validateOutboundUrl(url);
  const verb = String(method || 'GET').toUpperCase();
  if (!ALLOWED_METHODS.has(verb)) {
    throw new OutboundError('Unsupported HTTP method.');
  }
  if (!secretHeaderName || !HEADER_NAME_PATTERN.test(secretHeaderName)) {
    throw new OutboundError('Invalid secret header name.');
  }
  if (FORBIDDEN_HEADERS.has(secretHeaderName.toLowerCase())) {
    throw new OutboundError('That header cannot carry the secret.');
  }

  const outboundHeaders = {};
  if (headers !== undefined && headers !== null) {
    if (typeof headers !== 'object' || Array.isArray(headers)) {
      throw new OutboundError('Headers must be an object of string values.');
    }
    const entries = Object.entries(headers);
    if (entries.length > 30) throw new OutboundError('Too many request headers.');
    for (const [name, value] of entries) {
      if (!HEADER_NAME_PATTERN.test(name) || FORBIDDEN_HEADERS.has(name.toLowerCase())) {
        throw new OutboundError(`Header "${name}" is not allowed.`);
      }
      if (typeof value !== 'string' || value.length > 8192) {
        throw new OutboundError(`Header "${name}" must be a string under 8192 characters.`);
      }
      if (/[\r\n\0]/.test(value)) {
        throw new OutboundError(`Header "${name}" cannot contain line breaks or NUL bytes.`);
      }
      outboundHeaders[name] = value;
    }
  }

  // Node's http.request sends no User-Agent, and some APIs (GitHub among them)
  // reject such requests outright. A caller-supplied value still wins.
  const hasUserAgent = Object.keys(outboundHeaders).some(
    (name) => name.toLowerCase() === 'user-agent',
  );
  if (!hasUserAgent) outboundHeaders['User-Agent'] = USER_AGENT;

  let payload = null;
  if (body !== undefined && body !== null) {
    if (verb === 'GET' || verb === 'HEAD') {
      throw new OutboundError('GET and HEAD requests cannot include a body.');
    }
    if (typeof body !== 'string') throw new OutboundError('Request body must be a string.');
    payload = Buffer.from(body, 'utf8');
    if (payload.length > MAX_REQUEST_BODY_BYTES) {
      throw new OutboundError('Request body is too large (limit 64 KiB).');
    }
    outboundHeaders['Content-Length'] = String(payload.length);
  }

  // Set last so caller-provided headers cannot override the injected secret.
  const injectedValue = `${valuePrefix ?? ''}${secretValue}`;
  if (/[\r\n\0]/.test(injectedValue)) {
    throw new OutboundError('The secret cannot be used in an HTTP header (line break or NUL byte).');
  }
  if (Buffer.byteLength(injectedValue, 'utf8') > 8192) {
    throw new OutboundError('The secret is too large to place in an HTTP header.');
  }
  outboundHeaders[secretHeaderName] = injectedValue;

  // Resolve once and pin the answer: the transport must never perform its own
  // DNS lookup, which is what a rebinding attack would exploit.
  const host = stripBrackets(target.hostname);
  const allowLoopback = isLiteralLoopback(host);
  const vetted = await resolveVettedAddress(host, { allowLoopback });
  const pinnedLookup = createPinnedLookup(vetted.address, vetted.family);

  const limit = Math.max(1, Number(maxResponseBytes) || MAX_RESPONSE_BYTES);

  return await new Promise((resolve, reject) => {
    const transport = target.protocol === 'https:' ? https : http;
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      fn(value);
    };

    const requestOptions = {
      method: verb,
      headers: outboundHeaders,
      timeout: Math.min(Math.max(Number(timeoutMs) || DEFAULT_TIMEOUT_MS, 1000), 60000),
      lookup: pinnedLookup,
    };
    if (autoSelectFamily === true || autoSelectFamily === false) {
      requestOptions.autoSelectFamily = autoSelectFamily;
    }
    // TLS SNI belongs to the original hostname, never the pinned IP.
    if (target.protocol === 'https:' && net.isIP(host) === 0) {
      requestOptions.servername = host;
    }

    let request;
    try {
      request = transport.request(
        target,
        requestOptions,
        (response) => {
          const chunks = [];
          let total = 0;
          let truncated = false;
          const build = () => ({
            status: response.statusCode ?? 0,
            statusText: redact(response.statusMessage ?? '', secretValue),
            contentType: redact(response.headers['content-type'] ?? '', secretValue) || null,
            body: redact(Buffer.concat(chunks).subarray(0, limit).toString('utf8'), secretValue),
            truncated,
          });

          response.on('data', (chunk) => {
            if (truncated) return;
            if (total + chunk.length <= limit) {
              chunks.push(chunk);
              total += chunk.length;
              return;
            }
            const keep = Math.max(0, limit - total);
            if (keep > 0) chunks.push(chunk.subarray(0, keep));
            total += keep;
            truncated = true;
            // Stop the transfer instead of draining an unbounded stream.
            response.destroy();
            finish(resolve, build());
          });
          response.on('end', () => finish(resolve, build()));
          response.on('error', () => {
            if (truncated) return;
            finish(reject, new OutboundError('The response could not be read.'));
          });
        },
      );
    } catch {
      finish(reject, new OutboundError('The request could not be created.'));
      return;
    }

    request.on('timeout', () => {
      request.destroy(new Error('timeout'));
    });
    request.on('error', (error) => {
      const reason = error && error.message === 'timeout' ? 'Request timed out.' : 'Request failed.';
      finish(reject, new OutboundError(reason));
    });

    try {
      if (payload) request.write(payload);
      request.end();
    } catch {
      request.destroy();
      finish(reject, new OutboundError('The request could not be sent.'));
    }
  });
}
