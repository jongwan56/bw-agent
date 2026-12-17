import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import native from '../src/native.mjs';
import {
  credentialIdToBase64,
  credentialIdToBytes,
  selectPasskey,
  toBase64Url,
  toStandardBase64,
  withPasskey,
} from '../src/passkey.mjs';

describe('passkey helpers', () => {
  it('normalizes base64 and base64url', () => {
    assert.equal(toStandardBase64('ab-_c'), 'ab+/c===');
    assert.equal(toBase64Url(Buffer.from([0xfb, 0xff, 0x00])), '-_8A');
  });

  it('decodes UUID, b64.-prefixed, and raw base64 credential IDs', () => {
    const uuid = '00112233-4455-6677-8899-aabbccddeeff';
    assert.equal(credentialIdToBytes(uuid).toString('hex'), '00112233445566778899aabbccddeeff');

    const rawBytes = Buffer.from([1, 2, 3, 4, 5]);
    const b64Prefixed = `b64.${rawBytes.toString('base64')}`;
    assert.deepEqual(credentialIdToBytes(b64Prefixed), rawBytes);
    assert.equal(credentialIdToBase64(b64Prefixed), rawBytes.toString('base64'));
  });

  it('selects passkeys by exact or suffix rpId and rejects ambiguity', () => {
    const item = {
      name: 'Multi',
      login: {
        fido2Credentials: [
          { rpId: 'github.com', userName: 'alice' },
          { rpId: 'gitlab.com', userName: 'alice' },
        ],
      },
    };
    assert.equal(selectPasskey(item, 'github.com').rpId, 'github.com');
    assert.equal(selectPasskey(item, 'gist.github.com').rpId, 'github.com');
    assert.throws(() => selectPasskey(item));
    assert.throws(() => selectPasskey(item, 'unknown.org'));
  });

  function fixture(t, decision) {
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const keyValue = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
    const item = { login: { fido2Credentials: [{
      credentialId: '00112233-4455-6677-8899-aabbccddeeff',
      rpId: 'example.com', userName: 'alice', keyValue,
    }] } };
    const frame = { id: 'top', loaderId: 'one', url: 'https://example.com/login', securityOrigin: 'https://example.com' };
    const request = { challenge: crypto.randomBytes(32).toString('base64url'), allow: [] };
    const events = [];
    const auth = t.mock.method(native, 'verifyDeviceOwner', async (...args) => {
      events.push('verify');
      return decision?.(...args);
    });
    const send = async (method, params) => {
      if (method === 'Page.getFrameTree') return { frameTree: { frame } };
      assert.equal(method, 'Runtime.evaluate');
      const code = params.expression;
      assert.ok(!code.includes(keyValue));
      assert.doesNotMatch(code, /\.focus\s*\(/);
      if (code.endsWith('?.close()')) events.push('close');
      if (code.includes('?.finish(')) events.push('finish');
      return { result: { value: code.endsWith('?.request') ? request : true } };
    };
    return { send, item, frame, events, auth, request };
  }

  it('refuses an unverifiable configured server before fetching the item', async t => {
    const f = fixture(t);
    const previous = process.env;
    process.env = { BW_AGENT_HOME: '/nonexistent-bw-agent-fixture', BW_AGENT_PORT: '19001',
      BW_AGENT_SERVER_URL: 'https://vault.example.org' };
    const get = t.mock.method(globalThis, 'fetch', async () => ({
      ok: true, json: async () => ({ success: true, data: { status: 'unlocked', serverUrl: null } }),
    }));
    try {
      await assert.rejects(withPasskey(f.send, 'item', () => {}), /profile mismatch/);
      assert.equal(get.mock.callCount(), 1);
    } finally {
      process.env = previous;
    }
  });

  it('requires an exact affirmative decision on each operation', async t => {
    let decision = true;
    const f = fixture(t, (reason, timeout) => {
      assert.match(reason, /https:\/\/example\.com as alice/);
      assert.ok(timeout > 0 && timeout <= 120000);
      return decision;
    });
    assert.equal(await withPasskey(f.send, f.item, () => 'ok'), 'ok');
    decision = false;
    await assert.rejects(withPasskey(f.send, f.item, () => 'ok'), /denied/);
    assert.deepEqual(f.events, ['verify', 'finish', 'close', 'verify', 'close']);
  });

  it('ignores late approval and refuses malformed provider results', async t => {
    let complete;
    const f = fixture(t, () => new Promise(resolve => { complete = resolve; }));
    await assert.rejects(withPasskey(f.send, f.item, () => 'ok', { ttlMs: 50 }), /timed out/);
    complete(true);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(f.events, ['verify', 'close']);
    f.auth.mock.mockImplementation(() => 'true');
    await assert.rejects(withPasskey(f.send, f.item, () => 'ok'), /denied/);
    assert.ok(!f.events.includes('finish'));
  });

  it('rejects a changed document even on the same origin', async t => {
    const f = fixture(t, () => { f.frame.loaderId = 'two'; return true; });
    await assert.rejects(withPasskey(f.send, f.item, () => 'ok'), /navigated/);
    assert.deepEqual(f.events, ['verify', 'close']);
  });

  it('rejects public suffixes, mismatched origins and incompatible IDs before prompting', async t => {
    const f = fixture(t);
    f.request.allow.push('different');
    await assert.rejects(withPasskey(f.send, f.item, () => 'ok'), /incompatible/);
    f.item.login.fido2Credentials[0].rpId = 'com';
    await assert.rejects(withPasskey(f.send, f.item, () => 'ok'), /Origin/);
    f.frame.securityOrigin = 'https://other.example';
    await assert.rejects(withPasskey(f.send, f.item, () => 'ok'), /origin mismatch/);
    assert.equal(f.auth.mock.callCount(), 0);
  });

  it('cleans up on provider, callback and installation failure', async t => {
    const f = fixture(t, () => { throw new Error('provider unavailable'); });
    await assert.rejects(withPasskey(f.send, f.item, () => 'ok'), /provider unavailable/);
    await assert.rejects(withPasskey(f.send, f.item, () => { throw new Error('callback failed'); }), /callback failed/);
    const fail = (m, p) => {
      if (p.expression?.startsWith('(function')) throw new Error('install failed');
      return f.send(m, p);
    };
    await assert.rejects(withPasskey(fail, f.item, () => 'ok'), /install failed/);
    assert.equal(f.events.filter(x => x === 'close').length, 3);
    assert.equal(f.auth.mock.callCount(), 1);
    assert.ok(!f.events.includes('finish'));
  });
});
