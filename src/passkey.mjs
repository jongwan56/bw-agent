// The browser supplies a challenge. Only the trusted local host sees the vault
// item and signs after OS verification for this specific document and account.
import native from './native.mjs';
import crypto from 'node:crypto';
import { resolveProfile } from './config.mjs';

const DEFAULT_TTL_MS = 120_000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function toStandardBase64(value) {
  if (typeof value !== 'string' || !value.length) {
    throw new Error('Expected non-empty base64/base64url string');
  }
  const trimmed = value.trim();
  const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return normalized + pad;
}

export function toBase64Url(bufOrString) {
  const buf = Buffer.isBuffer(bufOrString)
    ? bufOrString
    : Buffer.from(toStandardBase64(bufOrString), 'base64');
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function credentialIdToBytes(encodedCredentialId) {
  if (typeof encodedCredentialId !== 'string' || !encodedCredentialId.trim()) {
    throw new Error('Passkey entry is missing credentialId.');
  }
  const raw = encodedCredentialId.trim();
  if (raw.startsWith('b64.')) {
    return Buffer.from(toStandardBase64(raw.slice(4)), 'base64');
  }
  if (UUID_RE.test(raw)) {
    return Buffer.from(raw.replace(/-/g, ''), 'hex');
  }
  return Buffer.from(toStandardBase64(raw), 'base64');
}

export function credentialIdToBase64(encodedCredentialId) {
  return credentialIdToBytes(encodedCredentialId).toString('base64');
}

export function selectPasskey(item, rpId) {
  const creds = item?.login?.fido2Credentials;
  if (!Array.isArray(creds) || creds.length === 0) {
    throw new Error(`Vault item "${item?.name || item?.id || 'unknown'}" has no passkeys (fido2Credentials).`);
  }
  if (!rpId) {
    if (creds.length === 1) return creds[0];
    throw new Error(
      `Multiple passkeys found (${creds.map((c) => `${c.rpId}/${c.userName}`).join(', ')}); specify rpId.`,
    );
  }
  const target = rpId.toLowerCase().replace(/\.$/, '');
  const exact = creds.filter((c) => (c.rpId || '').toLowerCase() === target);
  if (exact.length === 1) return exact[0];
  const suffix = creds.filter((c) => {
    const r = (c.rpId || '').toLowerCase();
    return r && (target === r || target.endsWith('.' + r));
  });
  if (suffix.length === 1) return suffix[0];
  throw new Error(
    `Could not uniquely match passkey for rpId "${rpId}". Available: ${creds.map((c) => c.rpId).join(', ')}`,
  );
}

// Serialized into the current top-level document only. No vault data belongs here.
function installBridge(token, origin, rp, ttl) {
  if (!isSecureContext || window !== top || location.origin !== origin ||
      !globalThis.CredentialsContainer || window[token]) return false;
  const proto = CredentialsContainer.prototype;
  const original = proto.get;
  let notify, resolve, reject, allow, abort, timer, closed = false;
  const request = new Promise(done => { notify = done; });
  function close() {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    abort?.();
    if (proto.get === get) proto.get = original;
    delete window[token];
    notify(null);
    reject?.(new DOMException('Authentication cancelled', 'NotAllowedError'));
  }
  function bytes(value) {
    return ArrayBuffer.isView(value)
      ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
      : new Uint8Array(value);
  }
  function encode(value) {
    return btoa(String.fromCharCode(...bytes(value))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  }
  function decode(text) {
    return Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)).buffer;
  }
  function get(options) {
    const pk = options?.publicKey;
    if (!pk || (pk.rpId || location.hostname).toLowerCase() !== rp) return original.call(this, options);
    if (closed || resolve || options.signal?.aborted || options.mediation === 'conditional' ||
        pk.extensions?.prf || pk.extensions?.largeBlob) {
      return Promise.reject(new DOMException('Unsupported or cancelled request', 'NotAllowedError'));
    }
    return new Promise((ok, fail) => {
      const challenge = bytes(pk.challenge);
      if (challenge.length < 16 || challenge.length > 1024) throw new TypeError('Invalid challenge');
      allow = (pk.allowCredentials || []).filter(e => e.type === 'public-key').map(e => encode(e.id));
      if (pk.allowCredentials?.length && !allow.length) throw new TypeError('Invalid credential list');
      resolve = ok;
      reject = fail;
      options.signal?.addEventListener('abort', close, { once: true });
      abort = () => options.signal?.removeEventListener('abort', close);
      if (pk.timeout > 0 && pk.timeout < ttl) {
        clearTimeout(timer);
        timer = setTimeout(close, pk.timeout);
      }
      notify({ challenge: encode(challenge), allow });
    });
  }
  function finish(json) {
    if (closed || !resolve || location.origin !== origin || (allow.length && !allow.includes(json.id))) return false;
    const response = Object.create(AuthenticatorAssertionResponse.prototype);
    for (const name of ['clientDataJSON', 'authenticatorData', 'signature', 'userHandle']) {
      const value = json.response[name];
      Object.defineProperty(response, name, { value: value ? decode(value) : null, enumerable: true });
    }
    const credential = Object.create(PublicKeyCredential.prototype);
    for (const [name, value] of Object.entries({
      id: json.id, rawId: decode(json.id), type: 'public-key', authenticatorAttachment: 'platform',
      response, getClientExtensionResults: () => ({}),
    })) Object.defineProperty(credential, name, { value, enumerable: true });
    Object.defineProperty(credential, 'toJSON', {
      value: () => json, writable: true, configurable: true,
    });
    resolve(credential);
    close();
    return true;
  }
  Object.defineProperty(window, token, { value: { request, close, finish }, configurable: true });
  proto.get = get;
  timer = setTimeout(close, ttl);
  return proto.get === get;
}

async function frame(send) {
  const { frameTree } = await send('Page.getFrameTree', {});
  const current = frameTree?.frame;
  if (!current?.id || !current.loaderId || current.parentId) throw new Error('Missing top-level document');
  const url = new URL(current.url);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && url.hostname === 'localhost')) {
    throw new Error('Passkeys require a secure top-level origin');
  }
  if (current.securityOrigin !== url.origin) throw new Error('Document security origin mismatch');
  return { id: current.id, loader: current.loaderId, origin: url.origin, host: url.hostname };
}

async function evaluate(send, expression) {
  const reply = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (reply?.exceptionDetails || !reply?.result) throw new Error('Browser passkey operation failed');
  return reply.result.value;
}

async function verifyAndSign({ credential, id, rp, origin, account, challenge, deadline, checkDocument }) {
  const reason = `Sign in to ${origin} as ${account} (passkey for ${rp})`;
  const remaining = Math.floor(deadline - performance.now());
  if (remaining < 1) throw new Error('Passkey request expired');
  const verified = await native.verifyDeviceOwner(reason, remaining);
  if (verified !== true) throw new Error('Device owner authentication denied');
  await checkDocument();

  const der = Buffer.from(toStandardBase64(credential.keyValue), 'base64');
  let key;
  try {
    key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  } finally {
    der.fill(0);
  }
  const algorithm = key.asymmetricKeyType === 'ec'
    ? new Map([['prime256v1', 'sha256'], ['secp384r1', 'sha384'], ['secp521r1', 'sha512']]).get(key.asymmetricKeyDetails.namedCurve)
    : new Map([['rsa', 'sha256'], ['ed25519', null]]).get(key.asymmetricKeyType);
  if (algorithm === undefined) throw new Error('Unsupported passkey algorithm');

  const client = Buffer.from(JSON.stringify({ type: 'webauthn.get', origin, challenge, crossOrigin: false }));
  const hash = value => crypto.createHash('sha256').update(value).digest();
  // Synced, backup-eligible credentials only. No unpersisted counter increments.
  const auth = Buffer.alloc(37);
  hash(rp).copy(auth);
  // The fresh owner check supplies both presence and verification. Bitwarden
  // synced passkeys are multi-device. Do not claim a backup we cannot confirm.
  const presenceAndVerification = 0x01 | 0x04;
  const backupEligible = 0x08;
  auth[32] = presenceAndVerification | backupEligible;
  const signature = crypto.sign(algorithm, Buffer.concat([auth, hash(client)]), key);
  return {
    id, rawId: id, type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: {},
    response: {
      clientDataJSON: toBase64Url(client), authenticatorData: toBase64Url(auth),
      signature: toBase64Url(signature), userHandle: credential.userHandle ? toBase64Url(credential.userHandle) : null,
    },
  };
}

async function fetchItem(itemId, profile, port) {
  if (!/^[a-z0-9_-]+$/i.test(itemId) || !Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error('Invalid vault item ID or port');
  }
  const get = async path => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, { redirect: 'error', signal: AbortSignal.timeout(15000) });
    const body = await res.json().catch(() => null);
    if (!res.ok || body?.success !== true || !body.data) throw new Error('Vault unavailable');
    return body.data;
  };
  const data = await get('/status');
  const status = data.template ?? data;
  if (status.status !== 'unlocked' ||
      (profile.email && status.userEmail?.toLowerCase() !== profile.email.toLowerCase()) ||
      (profile.serverUrl && (typeof status.serverUrl !== 'string' || !status.serverUrl ||
        status.serverUrl.replace(/\/+$/, '') !== profile.serverUrl.replace(/\/+$/, '')))) {
    throw new Error('Vault locked or profile mismatch');
  }
  const item = await get('/object/item/' + itemId);
  if (item.id !== itemId) throw new Error('Unexpected vault item');
  return item;
}

export async function withPasskey(send, itemOrId, fn, opts = {}) {
  if (typeof send !== 'function' || typeof fn !== 'function') throw new TypeError('Expected CDP sender and callback');
  const doc = await frame(send);
  const profile = typeof itemOrId === 'string' ? resolveProfile(opts.profile) : null;
  const item = profile ? await fetchItem(itemOrId, profile, opts.port ?? profile.port) : itemOrId;
  const credential = structuredClone(selectPasskey(item, opts.rpId ?? doc.host));
  const rp = credential.rpId?.toLowerCase();
  if (!rp || !native.validRelyingParty(rp) || !(doc.host === rp || doc.host.endsWith('.' + rp))) {
    throw new Error('Origin does not match credential RP');
  }
  if (!credential.keyValue || credential.backupEligible === false || ![undefined, null, 0, '0'].includes(credential.counter)) throw new Error('Expected a synced, counterless passkey');
  const id = toBase64Url(credentialIdToBytes(credential.credentialId));
  if (!id) throw new Error('Missing credential ID');
  const account = credential.userName || item.login?.username;
  if (!account || typeof account !== 'string' || account.length > 128 || /[\p{C}\p{Zl}\p{Zp}]/u.test(account)) {
    throw new Error('Missing or unsafe passkey account label');
  }
  const ttl = opts.ttlMs ?? DEFAULT_TTL_MS;
  if (!Number.isInteger(ttl) || ttl <= 0 || ttl > DEFAULT_TTL_MS) throw new Error('Invalid session timeout');
  const deadline = performance.now() + ttl;
  const token = '__bw_agent_passkey_' + crypto.randomBytes(16).toString('hex');
  const ref = `window[${JSON.stringify(token)}]`;
  const args = [token, doc.origin, rp, ttl].map(x => JSON.stringify(x)).join(',');
  let active = true;
  async function checkDocument() {
    const now = await frame(send);
    if (!active || performance.now() >= deadline || doc.id !== now.id || doc.loader !== now.loader ||
        doc.origin !== now.origin || !await evaluate(send, `Boolean(${ref})`) ||
        !active || performance.now() >= deadline) {
      throw new Error('Passkey request expired, cancelled or navigated');
    }
  }
  async function handleRequest() {
    const request = await evaluate(send, `${ref}?.request`);
    if (!active) return;
    const challenge = request?.challenge;
    if (typeof challenge !== 'string' || !/^[A-Za-z0-9_-]{22,1366}$/.test(challenge) ||
        Buffer.from(challenge, 'base64url').toString('base64url') !== challenge ||
        !Array.isArray(request.allow) || (request.allow.length && !request.allow.includes(id))) {
      throw new Error('Cancelled or incompatible passkey request');
    }
    await checkDocument();
    const response = await verifyAndSign({
      credential, id, rp, origin: doc.origin, account, challenge, deadline, checkDocument,
    });
    if (!active || performance.now() >= deadline) throw new Error('Passkey request expired');
    if (!await evaluate(send, `${ref}?.finish(${JSON.stringify(response)})`)) throw new Error('Passkey delivery failed');
  }
  let timer;
  try {
    if (!await evaluate(send, `(${installBridge})(${args})`)) throw new Error('Passkey bridge unavailable');
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('Passkey request timed out')), ttl);
    });
    const action = Promise.resolve()
      .then(() => fn({ rpId: rp, userName: account, credentialId: id }))
      .catch(error => { active = false; throw error; });
    const signer = handleRequest();
    return await Promise.race([timeout, Promise.all([action, signer]).then(([out]) => out)]);
  } finally {
    active = false;
    clearTimeout(timer);
    try {
      await evaluate(send, `${ref}?.close()`);
    } catch {
      throw new Error('Could not confirm passkey cleanup. Close the browser target.');
    }
  }
}
