import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { resolveProfile, saveProfile } from '../src/config.mjs';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'native',
  process.platform === 'win32' ? 'bw-agent.exe' : 'bw-agent');

function runCli(args, { env = {}, stdin = null } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(BIN, args, {
      env: { ...process.env, ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    if (stdin !== null) child.stdin.end(stdin);
    else child.stdin.end();
  });
}

describe('bw-agent CLI end-to-end against mock bw serve', () => {
  let server;
  let port;
  let tmpHome;
  let items;
  let orgs;
  let collections;
  let syncCalls;
  let writes = 0;
  let serverUrl = 'https://vault.acme.example';
  let account = 'alice@acme.example';

  before(async () => {
    tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'bw-agent-cli-'));
    syncCalls = 0;

    orgs = [
      { id: 'org-acme', name: 'Acme', status: 2, type: 0, enabled: true },
    ];
    collections = [
      { id: 'col-eng', organizationId: 'org-acme', name: 'Engineering', readOnly: true, hidePasswords: false },
      { id: 'col-ops', organizationId: 'org-acme', name: 'Operations' },
    ];
    items = [
      {
        id: 'item-gh',
        type: 1,
        name: 'GitHub Acme',
        organizationId: 'org-acme',
        collectionIds: ['col-eng'],
        folderId: null,
        notes: 'internal note',
        login: {
          username: 'bot@acme.example',
          password: 'UltraSecretGhPassword!42',
          totp: 'JBSWY3DPEHPK3PXP',
          uris: [{ match: null, uri: 'https://github.com/login' }],
        },
        fields: [
          { name: 'PAT', value: 'ghp_secret_token_987654', type: 1 },
          { name: 'Region', value: 'us-east-1', type: 0 },
        ],
      },
      {
        id: 'item-profile',
        type: 2,
        name: 'Profile',
        organizationId: null,
        collectionIds: [],
        notes: JSON.stringify({
          schema_version: 1,
          identity: { name: 'Alice' },
          contact: { email: 'alice@example.com' },
        }),
        fields: [],
      },
      {
        id: 'item-sensitive',
        type: 2,
        name: 'Sensitive',
        organizationId: null,
        collectionIds: [],
        notes: null,
        fields: [{ name: 'tax_id', value: '999-88-7777', type: 1 }],
      },
    ];

    server = http.createServer(async (req, res) => {
      const url = new URL(req.url, 'http://127.0.0.1');
      let rawBody = '';
      for await (const chunk of req) rawBody += chunk;
      if (['POST', 'PUT'].includes(req.method) && url.pathname.startsWith('/object/item')) writes++;
      const body = rawBody ? JSON.parse(rawBody) : null;

      const send = (status, payload) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
      };

      if (req.method === 'GET' && url.pathname === '/status') {
        return send(200, {
          success: true,
          data: {
            template: {
              status: 'unlocked',
              serverUrl,
              userEmail: account,
              lastSync: '2026-01-01T00:00:00.000Z',
            },
          },
        });
      }
      if (req.method === 'POST' && url.pathname === '/sync') {
        syncCalls += 1;
        return send(200, { success: true, data: { title: 'Syncing complete.' } });
      }
      if (req.method === 'GET' && url.pathname === '/list/object/organizations') {
        return send(200, { success: true, data: { data: orgs } });
      }
      // bw requires an organization ID for org-collections, even in a personal vault.
      if (url.pathname === '/list/object/org-collections' && !url.searchParams.has('organizationid')) {
        return send(400, { success: false, message: 'organizationid is required' });
      }
      if (req.method === 'GET' && url.pathname === '/list/object/collections') {
        return send(200, { success: true, data: { data: collections } });
      }
      if (req.method === 'GET' && url.pathname === '/list/object/items') {
        return send(200, { success: true, data: { data: items } });
      }
      if (req.method === 'GET' && url.pathname.startsWith('/object/item/')) {
        const id = decodeURIComponent(url.pathname.slice('/object/item/'.length));
        const found = items.find((i) => i.id === id);
        if (!found) return send(404, { success: false, message: 'Not found.' });
        return send(200, { success: true, data: found });
      }
      if (req.method === 'GET' && url.pathname.startsWith('/object/totp/')) {
        return send(200, { success: true, data: { data: '482910' } });
      }
      if (req.method === 'POST' && url.pathname === '/object/item') {
        const created = { ...body, id: `item-new-${items.length + 1}` };
        items.push(created);
        return send(200, { success: true, data: created });
      }
      if (req.method === 'PUT' && url.pathname.startsWith('/object/item/')) {
        const id = decodeURIComponent(url.pathname.slice('/object/item/'.length));
        const idx = items.findIndex((i) => i.id === id);
        if (idx === -1) return send(404, { success: false, message: 'Not found.' });
        items[idx] = { ...body, id };
        return send(200, { success: true, data: items[idx] });
      }

      return send(404, { success: false, message: `Unhandled ${req.method} ${url.pathname}` });
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = server.address().port;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpHome, { recursive: true, force: true });
  });

  it('initializes profile, lists profiles, and reports status/orgs/collections', async () => {
    const env = { BW_AGENT_HOME: tmpHome };

    const initRes = await runCli([
      'init',
      '--profile', 'work',
      '--server', 'https://vault.acme.example',
      '--email', 'alice@acme.example',
      '--port', String(port),
      '--profile-item-id', 'item-profile',
      '--sensitive-item-id', 'item-sensitive',
      '--default',
    ], { env });
    assert.equal(initRes.code, 0, initRes.stderr);
    const initJson = JSON.parse(initRes.stdout);
    assert.equal(initJson.profile, 'work');
    assert.equal(initJson.port, port);

    const profilesRes = await runCli(['profiles'], { env });
    assert.equal(profilesRes.code, 0);
    assert.equal(JSON.parse(profilesRes.stdout).length, 1);

    const statusRes = await runCli(['status'], { env });
    assert.equal(statusRes.code, 0, statusRes.stderr);
    assert.equal(JSON.parse(statusRes.stdout).status, 'unlocked');

    const orgsRes = await runCli(['orgs'], { env });
    assert.equal(orgsRes.code, 0);
    assert.equal(JSON.parse(orgsRes.stdout)[0].name, 'Acme');

    const colsRes = await runCli(['collections', '--org', 'Acme'], { env });
    assert.equal(colsRes.code, 0);
    const cols = JSON.parse(colsRes.stdout);
    assert.deepEqual(cols.map(c => [c.readOnly, c.hidePasswords]), [[true, false], [null, null]]);
  });

  it('rejects credential-bearing server URLs and case collisions without touching profiles', async t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bw-agent-server-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const env = { BW_AGENT_HOME: dir };
    const init = (name, url) => ['init', '-p', name, '--email', 'test@example.org', '--server', url];
    const reject = async (args, extra = {}) => {
      const result = await runCli(args, { env: { ...env, ...extra } });
      assert.equal(result.code, 1);
      assert.equal(result.stdout, '');
      assert.doesNotMatch(result.stderr, /marker/);
      assert.match(result.stderr, /case|server URL/);
    };
    const url = 'https://example.org/base';
    const bad = 'https://u:marker@example.org';
    for (const server of [bad, 'https://marker@example.org', url + '?marker', url + '#marker']) {
      await reject(init('team', server));
    }
    assert.deepEqual(fs.readdirSync(dir), []);
    const { configPath } = saveProfile('Team', { serverUrl: url }, { env });
    await reject(init('team', 'https://other.example.org'));
    await reject(['status', '-p', 'TEAM']);
    assert.equal(resolveProfile('Team', env).serverUrl, url);
    await reject(['status'], { BW_AGENT_SERVER_URL: bad });
    fs.writeFileSync(configPath, JSON.stringify({ serverUrl: bad }));
    await reject(['profiles']);
  });

  it('shares profiles with the JS SDK and keeps existing ports on reconfiguration', async t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bw-agent-compat-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const env = { BW_AGENT_HOME: dir };
    saveProfile('first', { email: 'first@example.com', serverUrl: 'https://example.com' }, { env });
    const args = ['init', '-p', 'second', '--server', 'https://example.com', '--email', 'second@example.com', '--default'];
    for (let i = 0; i < 2; i++) {
      const result = await runCli(args, { env });
      assert.equal(result.code, 0, result.stderr);
      assert.equal(JSON.parse(result.stdout).port, 18088);
      assert.equal(resolveProfile(null, env).name, 'second');
      assert.equal(resolveProfile(null, env).port, 18088);
    }
    const bad = await runCli(['-p', '../bad', 'status'], { env });
    assert.equal(bad.code, 1);
    assert.match(bad.stderr, /Invalid profile/);
  });

  it('rejects missing named profiles even with legacy overrides and requires the configured server', async () => {
    const env = { BW_AGENT_HOME: tmpHome, BW_AGENT_PORT: String(port),
      VW_CONFIG_FILE: path.join(tmpHome, 'profiles', 'work.json') };
    for (const extra of [{ BW_AGENT_PROFILE: 'typo' }, {}]) {
      const args = extra.BW_AGENT_PROFILE ? ['status'] : ['status', '-p', 'typo'];
      const result = await runCli(args, { env: { ...env, ...extra } });
      assert.equal(result.code, 1);
      assert.match(result.stderr, /Profile unavailable/);
    }
    try {
      for (serverUrl of [null, undefined, '', 'https://other.example']) {
        const result = await runCli(['status'], { env });
        assert.equal(result.code, 1);
        assert.match(result.stderr, /server/);
      }
    } finally {
      serverUrl = 'https://vault.acme.example';
    }
  });

  it('refuses a different account and omits raw server errors', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    account = 'different@example.com';
    try {
      const result = await runCli(['list'], { env });
      assert.equal(result.code, 1);
      assert.match(result.stderr, /account differs/);
      assert.equal(result.stdout, '');
    } finally {
      account = 'alice@acme.example';
    }
    const failed = await runCli(['update', '--item', 'missing'], { env, stdin: '{}' });
    assert.equal(failed.code, 1);
    assert.match(failed.stderr, /404/);
    assert.doesNotMatch(failed.stderr, /Not found/);
  });

  it('filters list by url, org, and collection without leaking secrets', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const res = await runCli([
      'list',
      '--profile', 'work',
      '--url', 'https://github.com/settings',
      '--org', 'Acme',
      '--collection', 'Engineering',
    ], { env });
    assert.equal(res.code, 0, res.stderr);
    assert.ok(!res.stdout.includes('UltraSecretGhPassword!42'));
    assert.ok(!res.stdout.includes('ghp_secret_token_987654'));
    const list = JSON.parse(res.stdout);
    assert.equal(list.length, 1);
    assert.equal(list[0].id, 'item-gh');
    assert.equal(list[0].organizationName, 'Acme');
    assert.deepEqual(list[0].collectionNames, ['Engineering']);
  });

  it('uses original URIs for matching and reports only web origins', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const uri = 'https://user:fixture@example.org:8443/private?q=fixture#fragment';
    const uris = items[0].login.uris;
    uris.push({ uri, match: 3 }, { uri: 'https://regex.example/path', match: 4 },
      { uri: 'custom://fixture' }, { uri: 'invalid' });
    try {
      for (const args of [['--url', uri], ['--search', '/private']]) {
        const result = await runCli(['list', ...args], { env });
        assert.equal(result.code, 0, result.stderr);
        assert.deepEqual(JSON.parse(result.stdout)[0].uris, ['https://github.com', 'https://example.org:8443']);
        assert.doesNotMatch(result.stdout, /fixture|private|fragment/);
      }
    } finally {
      uris.splice(1);
    }
  });

  it('pipes rendered templates to stdin and redacts echoed secrets', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const template = JSON.stringify({
      user: '__U__',
      pass: '__P__',
      otp: '__T__',
      pat: '__F__',
    })
      .replace('"__U__"', '{{username_json}}')
      .replace('"__P__"', '{{password_json}}')
      .replace('"__T__"', '{{totp_json}}')
      .replace('"__F__"', '{{field_json:PAT}}');

    // Child reads stdin, verifies exact secrets internally, and intentionally prints them to test redaction.
    const childCode = `
      const fs = require('fs');
      const d = JSON.parse(fs.readFileSync(0, 'utf8'));
      if (d.pass !== 'UltraSecretGhPassword!42') process.exit(2);
      if (d.otp !== '482910') process.exit(3);
      if (d.pat !== 'ghp_secret_token_987654') process.exit(4);
      process.stdout.write('ok:' + d.user + ':' + d.pass + ':' + d.otp + ':' + d.pat);
    `;

    const res = await runCli(
      ['pipe', '--item', 'item-gh', '--', process.execPath, '-e', childCode],
      { env, stdin: template },
    );
    assert.equal(res.code, 0, res.stderr);
    assert.equal(res.stdout, 'ok:bot@acme.example:[REDACTED]:[REDACTED]:[REDACTED]');
  });

  it('refuses ambiguous fields before injection or sensitive output', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const fields = items.find(i => i.id === 'item-sensitive').fields;
    fields.push({ type: 1, name: 'tax_id', value: 'second' });
    try {
      for (const args of [
        ['profile', 'get', '--sensitive', 'tax_id'],
        ['pipe', '--item', 'item-sensitive', '--', process.execPath, '-e', 'process.exit(9)'],
        ['run', '--item', 'item-sensitive', '--field', 'tax_id=TEST', '--', process.execPath, '-e', 'process.exit(9)'],
      ]) {
        const result = await runCli(args, { env, stdin: args[0] === 'pipe' ? '{{field:tax_id}}' : null });
        assert.equal(result.code, 1);
        assert.match(result.stderr, /Ambiguous stored field/);
        assert.equal(result.stdout, '');
      }
    } finally {
      fields.pop();
    }
  });

  it('runs child with BW_AGENT_* and VW_* env vars and redacts stdout', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const childCode = `
      if (process.env.BW_AGENT_PASSWORD !== 'UltraSecretGhPassword!42') process.exit(2);
      if (process.env.VW_PASSWORD !== process.env.BW_AGENT_PASSWORD) process.exit(3);
      if (process.env.GH_PAT !== 'ghp_secret_token_987654') process.exit(4);
      console.error(process.env.BW_AGENT_NOTES + ':' + process.env.REGION);
      console.log('ran with ' + process.env.BW_AGENT_PASSWORD + ' and ' + process.env.GH_PAT);
    `;
    const res = await runCli(
      ['run', '--item', 'item-gh', '--field', 'PAT=GH_PAT', '--field', 'Region=REGION', '--', process.execPath, '-e', childCode],
      { env },
    );
    assert.equal(res.code, 0, res.stderr);
    assert.equal(res.stderr.trim(), '[REDACTED]:[REDACTED]');
    assert.equal(res.stdout.trim(), 'ran with [REDACTED] and [REDACTED]');
  });

  it('rejects invalid generation options before writing and preserves child exit codes', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const count = items.length;
    const bad = await runCli(['create'], {
      env, stdin: JSON.stringify({ name: 'Example', generatePassword: { length: 'invalid' } }),
    });
    assert.equal(bad.code, 1);
    assert.equal(items.length, count);
    const res = await runCli(['run', '--item', 'item-gh', '--', process.execPath, '-e',
      'process.exit(process.env.BW_SESSION ? 2 : 42)'], { env: { ...env, BW_SESSION: 'fixture-only' } });
    assert.equal(res.code, 42);
  });

  it('creates items by organization/collection name with generated passwords and updates them', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const createRes = await runCli(['create'], {
      env,
      stdin: JSON.stringify({
        name: 'Cloudflare',
        organization: 'Acme',
        collections: ['Operations'],
        username: 'dns@acme.example',
        uris: ['https://dash.cloudflare.com'],
        generatePassword: true,
      }),
    });
    assert.equal(createRes.code, 0, createRes.stderr);
    const created = JSON.parse(createRes.stdout);
    assert.equal(created.ok, true);
    assert.equal(created.organizationId, 'org-acme');
    assert.deepEqual(created.collectionIds, ['col-ops']);
    assert.equal(created.generatedPassword, true);

    const savedInMock = items.find((i) => i.id === created.id);
    assert.ok(savedInMock.login.password.length >= 24);
    assert.ok(!createRes.stdout.includes(savedInMock.login.password));

    const updateRes = await runCli(['update', '--item', created.id], {
      env,
      stdin: JSON.stringify({
        fields: [{ name: 'Zone ID', value: 'zone-123', type: 'text' }],
      }),
    });
    assert.equal(updateRes.code, 0, updateRes.stderr);
    assert.equal(items.find((i) => i.id === created.id).fields[0].value, 'zone-123');
  });

  it('validates collection ownership for names and explicit IDs before creating items', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const before = writes;
    const create = patch => runCli(['create'], { env, stdin: JSON.stringify({ name: 'Test', ...patch }) });
    collections.push({ id: 'foreign', organizationId: 'org-other', name: 'Other team' });
    try {
      for (const patch of [
        { collections: ['Engineering'] }, { collectionIds: ['col-eng'] },
        { organization: 'Acme', collections: ['Other team'] },
        { organizationId: 'org-acme', collectionIds: ['col-eng', 'foreign'] },
        { organizationId: 'Acme', collectionIds: ['col-eng'] },
        { organizationId: 'org-acme', collectionIds: ['Engineering'] },
      ]) {
        assert.equal((await create(patch)).code, 1);
        assert.equal(writes, before);
      }
      const saved = await create({ organizationId: 'org-acme', collectionIds: ['col-ops'] });
      assert.equal(saved.code, 0, saved.stderr);
      assert.deepEqual(JSON.parse(saved.stdout).collectionIds, ['col-ops']);
    } finally {
      collections.pop();
    }
  });

  it('creates a login from TOTP alone and preserves hidden fields unless explicitly changed', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const created = await runCli(['create'], { env, stdin: JSON.stringify({
      name: 'OTP', totp: 'fixture', fields: [{ name: 'Key', value: 'first', type: 'hidden' }],
    }) });
    assert.equal(created.code, 0, created.stderr);
    const { id } = JSON.parse(created.stdout);
    const stored = () => items.find(item => item.id === id);
    assert.equal(stored().type, 1);
    assert.equal(stored().login.totp, 'fixture');
    for (const [change, expected] of [[{}, 1], [{ type: 'text' }, 0]]) {
      const result = await runCli(['update', '--item', id], { env, stdin: JSON.stringify({
        fields: [{ name: 'Key', value: 'second', ...change }],
      }) });
      assert.equal(result.code, 0, result.stderr);
      assert.equal(stored().fields[0].type, expected);
      assert.equal(stored().fields[0].value, 'second');
    }
  });

  it('rejects invalid, unsupported, conflicting and ineffective patches before writing', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const before = writes;
    const check = async (args, patch) => {
      const result = await runCli(args, { env, stdin: JSON.stringify(patch) });
      assert.equal(result.code, 1, JSON.stringify(patch));
      assert.equal(result.stdout, '');
      assert.equal(writes, before);
    };
    for (const patch of [
      { type: 'note', totp: 'fixture' }, { type: 'invalid' }, { passwrod: 'fixture' },
      { password: 'fixture', generatePassword: true }, { generatePassword: { lenght: 24 } },
      { uris: [{ uri: 'https://example.org', mtach: 1 }] },
    ]) await check(['create'], { name: 'fixture', ...patch });
    for (const patch of [
      {}, { fields: [] }, { name: 'GitHub Acme' }, { name: 'changed', passwrod: 'fixture' },
      { organization: 'Acme' }, { collectionIds: [] }, { type: 'note' }, { favorite: 'yes' },
      { fields: [{ name: 'PAT', value: 'new', type: 'unknown' }] },
      { fields: [{ name: 'PAT', value: 'new', typ: 'hidden' }] },
    ]) await check(['update', '--item', 'item-gh'], patch);
    await check(['update', '--item', 'item-profile'], { password: 'fixture', name: 'changed' });
  });

  it('reads and updates structured profile notes and sensitive fields', async () => {
    const env = { BW_AGENT_HOME: tmpHome };
    const getRes = await runCli(['profile', 'get', 'identity.name', 'contact.email'], { env });
    assert.equal(getRes.code, 0, getRes.stderr);
    assert.deepEqual(JSON.parse(getRes.stdout), {
      'identity.name': 'Alice',
      'contact.email': 'alice@example.com',
    });

    const sensRes = await runCli(['profile', 'get', '--sensitive', 'tax_id'], { env });
    assert.equal(sensRes.code, 0, sensRes.stderr);
    assert.deepEqual(JSON.parse(sensRes.stdout), { tax_id: '999-88-7777' });

    const setRes = await runCli(['profile', 'set'], {
      env,
      stdin: JSON.stringify({ 'identity.title': 'Engineer' }),
    });
    assert.equal(setRes.code, 0, setRes.stderr);

    const getRes2 = await runCli(['profile', 'get', 'identity.title'], { env });
    assert.equal(getRes2.code, 0, getRes2.stderr);
    assert.deepEqual(JSON.parse(getRes2.stdout), { 'identity.title': 'Engineer' });
  });
});
