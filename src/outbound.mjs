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
const PLACEHOLDER_PATTERN = /^\{\{([A-Za-z0-9_.-]{1,64})\}\}$/;
const SUPPORTED_TEMPLATE_MEDIA_TYPES = new Set([
  'application/x-www-form-urlencoded',
  'application/json',
]);
const USER_AGENT = 'neurosync-basevault/3.1.0';
const MAX_REQUEST_BODY_BYTES = 64 * 1024;
const MAX_RESPONSE_BYTES = 64 * 1024;
export const MAX_REQUEST_SECRETS = 16;
const DEFAULT_TIMEOUT_MS = 15000;

export class OutboundError extends Error {
  constructor(message, code = 'OUTBOUND') {
    super(message);
    this.name = 'OutboundError';
    this.code = code;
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

export function buildRedactionNeedles(secretValues) {
  const variants = new Set();
  for (const raw of secretValues) {
    if (typeof raw !== 'string' || raw.length === 0) continue;
    variants.add(raw);
    try {
      const pct = encodeURIComponent(raw);
      if (pct) variants.add(pct);
    } catch {
      // Ignore unpaired surrogates if any.
    }
    try {
      const form = new URLSearchParams([['v', raw]]).toString().slice(2);
      if (form) variants.add(form);
    } catch {
      // Ignore edge cases.
    }
    try {
      const jsonEscaped = JSON.stringify(raw).slice(1, -1);
      if (jsonEscaped) variants.add(jsonEscaped);
    } catch {
      // Ignore edge cases.
    }
  }
  return Array.from(variants).sort((a, b) => b.length - a.length);
}

function redactAll(text, needles) {
  if (!text || needles.length === 0) return text;
  let result = text;
  for (const needle of needles) {
    if (!needle) continue;
    result = result.split(needle).join('[REDACTED]');
  }
  return result;
}

function validateOutboundHeaders(headers) {
  const outboundHeaders = {};
  const seenLower = new Set();
  let contentTypeHeader = null;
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
      const lower = name.toLowerCase();
      if (seenLower.has(lower)) {
        throw new OutboundError(
          `Duplicate header "${name}".`,
          lower === 'content-type' ? 'INVALID_CONTENT_TYPE' : 'OUTBOUND',
        );
      }
      seenLower.add(lower);
      if (typeof value !== 'string' || value.length > 8192) {
        throw new OutboundError(`Header "${name}" must be a string under 8192 characters.`);
      }
      if (/[\r\n\0]/.test(value)) {
        throw new OutboundError(`Header "${name}" cannot contain line breaks or NUL bytes.`);
      }
      outboundHeaders[name] = value;
      if (lower === 'content-type') contentTypeHeader = value;
    }
  }
  return { outboundHeaders, contentTypeHeader };
}

function parseTemplateContentType(contentTypeHeader) {
  if (typeof contentTypeHeader !== 'string' || !contentTypeHeader.trim()) {
    throw new OutboundError(
      'A Content-Type header is required when using bodyTemplate.',
      'INVALID_CONTENT_TYPE',
    );
  }
  const parts = contentTypeHeader.split(';');
  const mediaType = parts[0].trim().toLowerCase();
  if (!SUPPORTED_TEMPLATE_MEDIA_TYPES.has(mediaType)) {
    throw new OutboundError(
      'bodyTemplate requires Content-Type "application/x-www-form-urlencoded" or "application/json".',
      'UNSUPPORTED_CONTENT_TYPE',
    );
  }
  for (const param of parts.slice(1)) {
    const trimmed = param.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim().toLowerCase();
    const val = trimmed.slice(eq + 1).trim().replace(/^"|"$/g, '').toLowerCase();
    if (key === 'charset' && val !== 'utf-8' && val !== 'utf8') {
      throw new OutboundError(
        'Only UTF-8 charset is supported with bodyTemplate.',
        'UNSUPPORTED_CONTENT_TYPE',
      );
    }
  }
  return mediaType;
}

function validateTemplateShape(bodyTemplate, rawSecrets, mediaType) {
  if (typeof bodyTemplate !== 'string' || bodyTemplate.length === 0) {
    throw new OutboundError('bodyTemplate must be a non-empty string.', 'MALFORMED_TEMPLATE');
  }
  if (bodyTemplate.includes('\0')) {
    throw new OutboundError('bodyTemplate cannot contain NUL bytes.', 'MALFORMED_TEMPLATE');
  }
  if (Buffer.byteLength(bodyTemplate, 'utf8') > MAX_REQUEST_BODY_BYTES) {
    throw new OutboundError('bodyTemplate is too large (limit 64 KiB).');
  }
  if (mediaType === 'application/x-www-form-urlencoded' && /[\r\n]/.test(bodyTemplate)) {
    throw new OutboundError(
      'Form bodyTemplate cannot contain line breaks.',
      'MALFORMED_TEMPLATE',
    );
  }
  if (mediaType === 'application/json') {
    try {
      JSON.parse(bodyTemplate);
    } catch {
      throw new OutboundError(
        'JSON bodyTemplate must be valid JSON with every placeholder inside a quoted JSON string.',
        'INVALID_JSON_TEMPLATE',
      );
    }
  }

  if (!Array.isArray(rawSecrets) || rawSecrets.length === 0) {
    throw new OutboundError(
      'bodyTemplate requires a non-empty secrets array.',
      'INVALID_BODY_SPEC',
    );
  }
  if (rawSecrets.length > MAX_REQUEST_SECRETS) {
    throw new OutboundError(
      `At most ${MAX_REQUEST_SECRETS} body secrets are allowed per request.`,
      'TOO_MANY_SECRETS',
    );
  }

  const normalizedSecrets = [];
  const declaredPlaceholders = new Set();
  for (const item of rawSecrets) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new OutboundError(
        'Each entry in secrets must be an object with name and placeholder.',
        'INVALID_BODY_SPEC',
      );
    }
    if (typeof item.name !== 'string' || item.name.length === 0) {
      throw new OutboundError(
        'Each entry in secrets must specify a non-empty secret name.',
        'INVALID_BODY_SPEC',
      );
    }
    if (typeof item.placeholder !== 'string' || !PLACEHOLDER_PATTERN.test(item.placeholder)) {
      throw new OutboundError(
        'Each placeholder must have the form {{name}} using letters, digits, dot, underscore, or hyphen.',
        'MALFORMED_TEMPLATE',
      );
    }
    if (declaredPlaceholders.has(item.placeholder)) {
      throw new OutboundError(
        `Duplicate placeholder "${item.placeholder}" in secrets.`,
        'MALFORMED_TEMPLATE',
      );
    }
    const prefix = item.valuePrefix === undefined ? '' : item.valuePrefix;
    if (typeof prefix !== 'string' || prefix.includes('\0') || Buffer.byteLength(prefix, 'utf8') > 1024) {
      throw new OutboundError(
        'Each secret valuePrefix must be a string up to 1024 bytes without NUL bytes.',
        'INVALID_BODY_SPEC',
      );
    }
    declaredPlaceholders.add(item.placeholder);
    normalizedSecrets.push({
      name: item.name,
      placeholder: item.placeholder,
      valuePrefix: prefix,
    });
  }

  // Single-pass placeholder check across the template.
  const scanPattern = /\{\{([^{}]*)\}\}/g;
  let cursor = 0;
  const usedPlaceholders = new Set();
  let match;
  while ((match = scanPattern.exec(bodyTemplate)) !== null) {
    const literal = bodyTemplate.slice(cursor, match.index);
    if (literal.includes('{{')) {
      throw new OutboundError(
        'Malformed placeholder syntax in bodyTemplate.',
        'MALFORMED_TEMPLATE',
      );
    }
    const token = match[0];
    if (!declaredPlaceholders.has(token)) {
      throw new OutboundError(
        `Unresolved placeholder "${token}" in bodyTemplate.`,
        'UNRESOLVED_PLACEHOLDER',
      );
    }
    usedPlaceholders.add(token);
    cursor = scanPattern.lastIndex;
  }
  const tail = bodyTemplate.slice(cursor);
  if (tail.includes('{{')) {
    throw new OutboundError(
      'Malformed placeholder syntax in bodyTemplate.',
      'MALFORMED_TEMPLATE',
    );
  }
  for (const placeholder of declaredPlaceholders) {
    if (!usedPlaceholders.has(placeholder)) {
      throw new OutboundError(
        `Declared placeholder "${placeholder}" was not found in bodyTemplate.`,
        'UNRESOLVED_PLACEHOLDER',
      );
    }
  }

  return normalizedSecrets;
}

/**
 * Validates all outbound HTTP shape rules (method, headers, Content-Type,
 * placeholders, JSON template structure, and unique secret count) BEFORE any
 * secret lookup, decryption, or DNS/network I/O.
 */
export function prepareSecretRequestSpec(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new OutboundError('Request specification must be an object.', 'INVALID_BODY_SPEC');
  }

  const hasHeaderSecret = input.name !== undefined && input.name !== null && input.name !== '';
  if (input.name !== undefined && input.name !== null && typeof input.name !== 'string') {
    throw new OutboundError('Secret name must be a string.', 'INVALID_BODY_SPEC');
  }

  const hasBodyTemplate = input.bodyTemplate !== undefined && input.bodyTemplate !== null;
  const hasRawBody = input.body !== undefined && input.body !== null;
  const hasBodySecrets = input.secrets !== undefined && input.secrets !== null;

  if (!hasHeaderSecret && !hasBodyTemplate) {
    throw new OutboundError(
      'Provide either a secret name (header mode) or bodyTemplate + secrets (body mode).',
      'INVALID_BODY_SPEC',
    );
  }
  if (!hasHeaderSecret && (input.headerName !== undefined || input.valuePrefix !== undefined)) {
    throw new OutboundError(
      'headerName and valuePrefix require a header secret name.',
      'INVALID_BODY_SPEC',
    );
  }
  if (hasBodyTemplate && hasRawBody) {
    throw new OutboundError('Cannot provide both body and bodyTemplate.', 'INVALID_BODY_SPEC');
  }
  if (!hasBodyTemplate && hasBodySecrets) {
    throw new OutboundError('secrets array requires bodyTemplate.', 'INVALID_BODY_SPEC');
  }

  const verb = String(input.method || 'GET').toUpperCase();
  if (!ALLOWED_METHODS.has(verb)) {
    throw new OutboundError('Unsupported HTTP method.');
  }

  const { contentTypeHeader } = validateOutboundHeaders(input.headers);

  let headerSecretName = null;
  if (hasHeaderSecret) {
    const targetHeader = input.headerName === undefined ? 'Authorization' : input.headerName;
    if (typeof targetHeader !== 'string' || !targetHeader || !HEADER_NAME_PATTERN.test(targetHeader)) {
      throw new OutboundError('Invalid secret header name.');
    }
    if (FORBIDDEN_HEADERS.has(targetHeader.toLowerCase())) {
      throw new OutboundError('That header cannot carry the secret.');
    }
    if (
      input.valuePrefix !== undefined &&
      (typeof input.valuePrefix !== 'string' ||
        /[\r\n\0]/.test(input.valuePrefix) ||
        Buffer.byteLength(input.valuePrefix, 'utf8') > 1024)
    ) {
      throw new OutboundError('Invalid header valuePrefix.');
    }
    headerSecretName = input.name;
  }

  if (hasRawBody) {
    if (verb === 'GET' || verb === 'HEAD') {
      throw new OutboundError('GET and HEAD requests cannot include a body.');
    }
    if (typeof input.body !== 'string') {
      throw new OutboundError('Request body must be a string.');
    }
    if (Buffer.byteLength(input.body, 'utf8') > MAX_REQUEST_BODY_BYTES) {
      throw new OutboundError('Request body is too large (limit 64 KiB).');
    }
  }

  let mediaType = null;
  let bodySecrets = [];
  if (hasBodyTemplate) {
    if (verb === 'GET' || verb === 'HEAD') {
      throw new OutboundError(
        'GET and HEAD requests cannot include a bodyTemplate.',
        'INVALID_BODY_SPEC',
      );
    }
    mediaType = parseTemplateContentType(contentTypeHeader);
    bodySecrets = validateTemplateShape(input.bodyTemplate, input.secrets, mediaType);
  }

  const uniqueSecretNames = [];
  const seenNames = new Set();
  if (hasHeaderSecret) {
    seenNames.add(headerSecretName);
    uniqueSecretNames.push(headerSecretName);
  }
  for (const entry of bodySecrets) {
    if (!seenNames.has(entry.name)) {
      seenNames.add(entry.name);
      uniqueSecretNames.push(entry.name);
    }
  }
  if (uniqueSecretNames.length > MAX_REQUEST_SECRETS) {
    throw new OutboundError(
      `At most ${MAX_REQUEST_SECRETS} unique secrets are allowed per request.`,
      'TOO_MANY_SECRETS',
    );
  }

  return {
    hasHeaderSecret,
    headerSecretName,
    hasBodyTemplate,
    mediaType,
    bodySecrets,
    uniqueSecretNames,
  };
}

/**
 * Single-pass template substitution with strict Content-Type encoding.
 * Substituted values are never re-scanned, preventing double expansion.
 */
export function renderBodyTemplate({ bodyTemplate, bodySecrets, mediaType }) {
  if (!SUPPORTED_TEMPLATE_MEDIA_TYPES.has(mediaType)) {
    throw new OutboundError(
      'bodyTemplate requires Content-Type "application/x-www-form-urlencoded" or "application/json".',
      'UNSUPPORTED_CONTENT_TYPE',
    );
  }
  const normalizedMeta = validateTemplateShape(
    bodyTemplate,
    Array.isArray(bodySecrets)
      ? bodySecrets.map((entry, index) => ({
          name: typeof entry?.name === 'string' && entry.name ? entry.name : `slot_${index}`,
          placeholder: entry?.placeholder,
          valuePrefix: entry?.valuePrefix,
        }))
      : bodySecrets,
    mediaType,
  );

  const placeholderMap = new Map();
  for (let index = 0; index < normalizedMeta.length; index += 1) {
    const entry = bodySecrets[index];
    if (typeof entry.value !== 'string') {
      throw new OutboundError(
        `Missing secret value for placeholder "${normalizedMeta[index].placeholder}".`,
        'UNRESOLVED_PLACEHOLDER',
      );
    }
    placeholderMap.set(normalizedMeta[index].placeholder, {
      value: entry.value,
      valuePrefix: normalizedMeta[index].valuePrefix,
    });
  }

  const scanPattern = /\{\{([^{}]*)\}\}/g;
  const parts = [];
  let cursor = 0;
  let match;
  while ((match = scanPattern.exec(bodyTemplate)) !== null) {
    const literal = bodyTemplate.slice(cursor, match.index);
    if (literal.includes('{{')) {
      throw new OutboundError(
        'Malformed placeholder syntax in bodyTemplate.',
        'MALFORMED_TEMPLATE',
      );
    }
    parts.push(literal);
    const entry = placeholderMap.get(match[0]);
    if (!entry) {
      throw new OutboundError(
        `Unresolved placeholder "${match[0]}" in bodyTemplate.`,
        'UNRESOLVED_PLACEHOLDER',
      );
    }
    const rawValue = `${entry.valuePrefix ?? ''}${entry.value}`;
    const encoded =
      mediaType === 'application/x-www-form-urlencoded'
        ? encodeURIComponent(rawValue)
        : JSON.stringify(rawValue).slice(1, -1);
    parts.push(encoded);
    cursor = scanPattern.lastIndex;
  }
  const tail = bodyTemplate.slice(cursor);
  if (tail.includes('{{')) {
    throw new OutboundError(
      'Malformed placeholder syntax in bodyTemplate.',
      'MALFORMED_TEMPLATE',
    );
  }
  parts.push(tail);

  const rendered = parts.join('');
  if (Buffer.byteLength(rendered, 'utf8') > MAX_REQUEST_BODY_BYTES) {
    throw new OutboundError('Rendered request body is too large (limit 64 KiB).');
  }
  if (mediaType === 'application/json') {
    try {
      JSON.parse(rendered);
    } catch {
      throw new OutboundError(
        'Rendered JSON body is invalid.',
        'INVALID_JSON_TEMPLATE',
      );
    }
  }
  return rendered;
}

/**
 * Performs an HTTP(S) request with decrypted secret(s) injected into a header
 * and/or a validated bodyTemplate. No secret is returned; raw and encoded
 * variants matching any injected secret are redacted in the response.
 */
export async function performSecretRequest({
  url,
  method = 'GET',
  headers = {},
  body,
  bodyTemplate,
  bodySecrets,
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

  const hasHeaderSecret = secretValue !== undefined && secretValue !== null;
  const hasBodyTemplate = bodyTemplate !== undefined && bodyTemplate !== null;
  const hasRawBody = body !== undefined && body !== null;

  if (!hasHeaderSecret && !hasBodyTemplate) {
    throw new OutboundError(
      'Provide either secretValue or bodyTemplate + bodySecrets.',
      'INVALID_BODY_SPEC',
    );
  }
  if (hasBodyTemplate && hasRawBody) {
    throw new OutboundError('Cannot provide both body and bodyTemplate.', 'INVALID_BODY_SPEC');
  }

  if (hasHeaderSecret) {
    if (typeof secretValue !== 'string') {
      throw new OutboundError('Header secret value must be a string.');
    }
    if (!secretHeaderName || typeof secretHeaderName !== 'string' || !HEADER_NAME_PATTERN.test(secretHeaderName)) {
      throw new OutboundError('Invalid secret header name.');
    }
    if (FORBIDDEN_HEADERS.has(secretHeaderName.toLowerCase())) {
      throw new OutboundError('That header cannot carry the secret.');
    }
  }

  const { outboundHeaders, contentTypeHeader } = validateOutboundHeaders(headers);

  // Node's http.request sends no User-Agent, and some APIs (GitHub among them)
  // reject such requests outright. A caller-supplied value still wins.
  const hasUserAgent = Object.keys(outboundHeaders).some(
    (name) => name.toLowerCase() === 'user-agent',
  );
  if (!hasUserAgent) outboundHeaders['User-Agent'] = USER_AGENT;

  let payload = null;
  if (hasBodyTemplate) {
    if (verb === 'GET' || verb === 'HEAD') {
      throw new OutboundError(
        'GET and HEAD requests cannot include a bodyTemplate.',
        'INVALID_BODY_SPEC',
      );
    }
    const mediaType = parseTemplateContentType(contentTypeHeader);
    const rendered = renderBodyTemplate({ bodyTemplate, bodySecrets, mediaType });
    payload = Buffer.from(rendered, 'utf8');
    if (payload.length > MAX_REQUEST_BODY_BYTES) {
      payload.fill(0);
      throw new OutboundError('Request body is too large (limit 64 KiB).');
    }
    outboundHeaders['Content-Length'] = String(payload.length);
  } else if (hasRawBody) {
    if (verb === 'GET' || verb === 'HEAD') {
      throw new OutboundError('GET and HEAD requests cannot include a body.');
    }
    if (typeof body !== 'string') throw new OutboundError('Request body must be a string.');
    payload = Buffer.from(body, 'utf8');
    if (payload.length > MAX_REQUEST_BODY_BYTES) {
      payload.fill(0);
      throw new OutboundError('Request body is too large (limit 64 KiB).');
    }
    outboundHeaders['Content-Length'] = String(payload.length);
  }

  try {
    // Set last so caller-provided headers cannot override the injected secret.
    if (hasHeaderSecret) {
      const injectedValue = `${valuePrefix ?? ''}${secretValue}`;
      if (/[\r\n\0]/.test(injectedValue)) {
        throw new OutboundError('The secret cannot be used in an HTTP header (line break or NUL byte).');
      }
      if (Buffer.byteLength(injectedValue, 'utf8') > 8192) {
        throw new OutboundError('The secret is too large to place in an HTTP header.');
      }
      const lowerSecretHeader = secretHeaderName.toLowerCase();
      for (const existingKey of Object.keys(outboundHeaders)) {
        if (existingKey.toLowerCase() === lowerSecretHeader) {
          delete outboundHeaders[existingKey];
        }
      }
      outboundHeaders[secretHeaderName] = injectedValue;
    }

    const secretValues = [];
    if (hasHeaderSecret) secretValues.push(secretValue);
    if (hasBodyTemplate && Array.isArray(bodySecrets)) {
      for (const entry of bodySecrets) {
        if (typeof entry?.value === 'string') secretValues.push(entry.value);
      }
    }
    const needles = buildRedactionNeedles(secretValues);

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
        if (payload) payload.fill(0);
        needles.length = 0;
        if (hasHeaderSecret) delete outboundHeaders[secretHeaderName];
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
              statusText: redactAll(response.statusMessage ?? '', needles),
              contentType: redactAll(response.headers['content-type'] ?? '', needles) || null,
              body: redactAll(Buffer.concat(chunks).subarray(0, limit).toString('utf8'), needles),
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
  } catch (error) {
    if (payload) payload.fill(0);
    throw error;
  }
}
