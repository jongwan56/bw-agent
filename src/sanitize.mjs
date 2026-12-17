import { StringDecoder } from 'node:string_decoder';
import native from './native.mjs';

export const baseDomain = native.baseDomain;

export function matchUri(targetUrl, uriObj) {
  const rawUri = (uriObj?.uri || '').trim();
  if (!rawUri) return null;
  const matchType = uriObj.match; // null/0=base domain, 1=host, 2=startsWith, 3=exact, 4=regex, 5=never
  if (matchType === 5) return null;

  let t;
  try { t = new URL(targetUrl); } catch {
    try { t = new URL(`https://${targetUrl}`); } catch { return null; }
  }

  if (matchType === 4) {
    try { return new RegExp(rawUri).test(t.href) ? 'regex' : null; } catch { return null; }
  }
  if (matchType === 3) return t.href === rawUri ? 'exact' : null;
  if (matchType === 2) return t.href.startsWith(rawUri) ? 'startsWith' : null;

  let u;
  try { u = new URL(rawUri); } catch {
    try { u = new URL(`https://${rawUri}`); } catch { return null; }
  }
  if (matchType === 1) {
    return t.host.toLowerCase() === u.host.toLowerCase() ? 'host' : null;
  }
  // Default (0 / null): base domain
  if (t.hostname.toLowerCase() === u.hostname.toLowerCase()) return 'host';
  return baseDomain(t.hostname) === baseDomain(u.hostname) ? 'domain' : null;
}

export function toSafeMetadata(item, { matchKind = null, orgMap = null, collectionMap = null } = {}) {
  const uris = [];
  for (const { uri, match } of item.login?.uris || []) {
    if (match === 4 || typeof uri !== 'string' || !URL.canParse(uri)) continue;
    const url = new URL(uri);
    if (url.protocol === 'https:' || url.protocol === 'http:') uris.push(url.origin);
  }
  const passkeys = (item.login?.fido2Credentials || []).map((c) => ({
    rpId: c.rpId || null,
    userName: c.userName || null,
  }));
  const organizationId = item.organizationId || null;
  const collectionIds = Array.isArray(item.collectionIds) ? item.collectionIds.filter(Boolean) : [];
  const meta = {
    id: item.id,
    type: item.type === 1 ? 'login' : item.type === 2 ? 'note' : `type:${item.type}`,
    name: item.name,
    organizationId,
    ...(organizationId && orgMap?.has(organizationId) ? { organizationName: orgMap.get(organizationId) } : {}),
    ...(collectionIds.length > 0 ? { collectionIds } : {}),
    ...(collectionIds.length > 0 && collectionMap
      ? { collectionNames: collectionIds.map((id) => collectionMap.get(id) || id) }
      : {}),
    folderId: item.folderId || null,
    username: item.login?.username || null,
    uris,
    hasPassword: Boolean(item.login?.password),
    hasTotp: Boolean(item.login?.totp),
    passkeys,
    fieldNames: (item.fields || []).map((f) => ({ name: f.name, type: f.type === 1 ? 'hidden' : 'text' })),
    hasNotes: Boolean(item.notes),
  };
  if (matchKind) meta.match = matchKind;
  return meta;
}

export function collectSecrets(item, totpCode = null) {
  const secrets = new Set();
  const add = (v) => {
    if (typeof v !== 'string' || !v.length) return;
    secrets.add(v);
    const json = JSON.stringify(v);
    secrets.add(json.slice(1, -1));
    secrets.add(JSON.stringify(json).slice(1, -1));
  };
  add(item.login?.password);
  add(item.login?.totp);
  add(totpCode);
  for (const c of item.login?.fido2Credentials || []) add(c.keyValue);
  for (const f of item.fields || []) {
    add(f.value);
  }
  add(item.notes);
  return [...secrets].sort((a, b) => b.length - a.length);
}

export function redactText(text, secrets) {
  return new native.Redactor(secrets).write(text, true);
}

export function createRedactingWriter(writeFn, secrets) {
  const redactor = new native.Redactor(secrets);
  const decoder = new StringDecoder('utf8');
  function emit(text, finish) {
    const safe = redactor.write(text, finish);
    if (safe) writeFn(safe);
  }
  return {
    write(chunk) {
      emit(typeof chunk === 'string' ? chunk : decoder.write(chunk), false);
    },
    end() {
      emit(decoder.end(), true);
    },
  };
}

export function generateStrongPassword(opts = {}) {
  const { length = 24, special = true } = opts;
  if (typeof special !== 'boolean') throw new TypeError('special must be a boolean');
  return native.generatePassword(length, special);
}

export function normalizeFields(fields) {
  return (fields || []).map(f => {
    if (!['hidden', 'text', 0, 1, undefined].includes(f.type)) throw new TypeError('Invalid field type');
    return {
      name: String(f.name),
      value: String(f.value ?? ''),
      type: f.type === 'hidden' || f.type === 1 ? 1 : 0,
      linkedId: null,
    };
  });
}
