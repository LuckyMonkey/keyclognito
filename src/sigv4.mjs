import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

function hex(buffer) {
  return buffer.toString('hex');
}

function sha256(value) {
  return hex(createHash('sha256').update(value).digest());
}

function hmac(key, value) {
  return createHmac('sha256', key).update(value).digest();
}

function equal(left, right) {
  return left.length === right.length && timingSafeEqual(left, right);
}

function awsEncode(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g, (char) => (
    `%${char.charCodeAt(0).toString(16).toUpperCase()}`
  ));
}

function canonicalQuery(url) {
  const values = [...url.searchParams]
    .map(([key, value]) => [awsEncode(key), awsEncode(value)])
    .sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
  return values.map(([key, value]) => `${key}=${value}`).join('&');
}

function canonicalHeaders(req, signed) {
  return signed.map((name) => {
    const value = (req.headers[name] ?? '').toString().trim().replace(/\s+/g, ' ');
    return `${name}:${value}\n`;
  }).join('');
}

function parseAuthorization(value) {
  const pattern = 'AWS4-HMAC-SHA256 Credential=([^/]+)\\/(\\d{8})\\/([^/]+)'
    + '\\/([^/]+)\\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$';
  return new RegExp(`^${pattern}`).exec(value);
}

function validDate(value, date, current) {
  if (!/^\d{8}T\d{6}Z$/.test(value || '')) return false;
  const parsed = Date.UTC(
    +value.slice(0, 4),
    +value.slice(4, 6) - 1,
    +value.slice(6, 8),
    +value.slice(9, 11),
    +value.slice(11, 13),
    +value.slice(13, 15),
  );
  return Math.abs(current - parsed) <= 5 * 60 * 1000 && date === value.slice(0, 8);
}

export function verifySigV4(req, body, credentials, region = 'us-east-1', current = Date.now()) {
  const match = parseAuthorization(req.headers.authorization || '');
  if (!match) return { ok: false, reason: 'missing' };
  const [, access, date, scopeRegion, service, signedText, signature] = match;
  const credential = credentials.find((item) => item.accessKeyId === access);
  if (!credential || scopeRegion !== region || service !== 'cognito-idp') {
    return { ok: false, reason: 'credential' };
  }
  const signed = signedText.split(';').map((name) => name.toLowerCase());
  if (!signed.includes('host') || !signed.includes('x-amz-date')) {
    return { ok: false, reason: 'headers' };
  }
  const amzDate = req.headers['x-amz-date'];
  if (!validDate(amzDate, date, current)) return { ok: false, reason: 'date' };
  const path = req.url?.split('?')[0] || '/';
  const url = new URL(`http://${req.headers.host || 'localhost'}${req.url || '/'}`);
  const payloadHash = req.headers['x-amz-content-sha256'] || sha256(body);
  if (payloadHash !== sha256(body)) return { ok: false, reason: 'body' };
  const canonical = [
    req.method || 'POST',
    path,
    canonicalQuery(url),
    canonicalHeaders(req, signed),
    signed.join(';'),
    payloadHash,
  ].join('\n');
  const scope = `${date}/${scopeRegion}/${service}/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${sha256(canonical)}`;
  const kDate = hmac(`AWS4${credential.secretAccessKey}`, date);
  const kRegion = hmac(kDate, scopeRegion);
  const kService = hmac(kRegion, service);
  const expected = hex(hmac(hmac(kService, 'aws4_request'), stringToSign));
  return { ok: equal(Buffer.from(expected), Buffer.from(signature)), reason: 'signature' };
}

export { sha256, awsEncode };
