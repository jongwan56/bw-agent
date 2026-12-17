// Disposable loopback fixture. This checks the passkey helper's output,
// never grants a session and never connects to a real account or vault.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, verify } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import native from '../src/native.mjs';
import { withPasskey } from '../src/passkey.mjs';

const { chromium } = createRequire(import.meta.url)('playwright-core');
const sha256 = input => createHash('sha256').update(input).digest();

test('local Chrome binds a synthetic assertion to one simulated approval', { timeout: 20000 }, async t => {
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<!doctype html><title>Local test only</title>');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const origin = `http://localhost:${server.address().port}`;
  const browser = await chromium.launch({ headless: true, channel: 'chrome', chromiumSandbox: true });
  t.after(() => browser.close());
  const ctx = await browser.newContext();
  await ctx.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const page = await ctx.newPage();
  await page.goto(origin);
  await page.evaluate(() => { window.originalGet = CredentialsContainer.prototype.get; });
  const cdp = await ctx.newCDPSession(page);
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const challenge = randomBytes(32);
  const item = { login: { fido2Credentials: [{
    rpId: 'localhost', userName: 'fixture',
    credentialId: randomBytes(16).toString('base64url'),
    keyValue: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
  }] } };
  let sentKeyMaterial = false;
  let approved = false;
  const verifier = t.mock.method(native, 'verifyDeviceOwner', async reason => {
    assert.ok(reason.includes(origin) && reason.includes('fixture'));
    return approved;
  });
  const attempt = () => withPasskey((method, params) => {
    assert.ok(['Runtime.evaluate', 'Page.getFrameTree'].includes(method));
    if (JSON.stringify(params).includes(item.login.fido2Credentials[0].keyValue)) sentKeyMaterial = true;
    return cdp.send(method, params);
  }, item, () => page.evaluate(async bytes => {
    const credential = await navigator.credentials.get({
      publicKey: { rpId: 'localhost', challenge: new Uint8Array(bytes), timeout: 3000 },
    });
    // Relying parties can replace the serializer before submitting a response.
    const serialize = credential.toJSON.bind(credential);
    credential.toJSON = () => ({ ...serialize(), wrapped: true });
    if (!JSON.parse(JSON.stringify(credential)).wrapped) throw new Error('Serializer override failed');
    const { response } = credential;
    return ['clientDataJSON', 'authenticatorData', 'signature'].map(k => [...new Uint8Array(response[k])]);
  }, [...challenge]), { port: 1 });
  await assert.rejects(attempt(), /authentication denied/);
  assert.ok(await page.evaluate(() => window.originalGet === CredentialsContainer.prototype.get));
  assert.equal(verifier.mock.callCount(), 1);
  approved = true;
  const result = await attempt();
  assert.equal(verifier.mock.callCount(), 2);
  const [client, auth, signature] = result.map(x => Buffer.from(x));
  const data = JSON.parse(client);
  assert.equal(data.type, 'webauthn.get');
  assert.equal(data.origin, origin);
  assert.equal(data.challenge, challenge.toString('base64url'));
  assert.deepEqual(auth.subarray(0, 32), sha256('localhost'));
  assert.ok(verify('sha256', Buffer.concat([auth, sha256(client)]), publicKey, signature));
  assert.equal(auth[32] & 5, 5);
  approved = false;
  await assert.rejects(attempt(), /authentication denied/);
  assert.equal(verifier.mock.callCount(), 3);
  assert.equal(sentKeyMaterial, false);
  assert.ok(await page.evaluate(() => window.originalGet === CredentialsContainer.prototype.get));
  await page.reload();
  assert.ok(await page.evaluate(() => !Object.getOwnPropertyNames(window).some(k => k.startsWith('__bw_agent_passkey_'))));
});
