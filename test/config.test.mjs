import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_PORT,
  allocateNextPort,
  listProfiles,
  resolveProfile,
  saveProfile,
  validateProfileName,
} from '../src/config.mjs';

describe('config & multi-profile management', () => {
  let tmpDir;
  let env;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bw-agent-cfg-'));
    env = { BW_AGENT_HOME: tmpDir };
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('rejects invalid or path-traversal profile names', () => {
    assert.throws(() => validateProfileName('../evil'));
    assert.throws(() => validateProfileName('a/b'));
    assert.throws(() => validateProfileName(''));
    assert.throws(() => validateProfileName('-bad'));
    assert.equal(validateProfileName('work_eu-1'), 'work_eu-1');
  });

  it('rejects server secrets before saving, listing or overriding a profile', () => {
    for (const serverUrl of ['https://marker@example.org', 'https://u:marker@example.org',
      'https://example.org/?token=marker', 'https://example.org/#marker']) {
      assert.throws(() => saveProfile('team', { serverUrl }, { env }), /server URL/);
      assert.deepEqual(listProfiles(env), []);
    }
    const { configPath } = saveProfile('team', { serverUrl: 'https://example.org/vault' }, { env });
    const bad = 'https://example.org/?marker';
    assert.throws(() => resolveProfile('team', { ...env, VW_SERVER_URL: bad }), /server URL/);
    fs.writeFileSync(configPath, JSON.stringify({ server_url: bad }));
    assert.throws(() => listProfiles(env), /server URL/);
    assert.throws(() => resolveProfile('team', env), /server URL/);
  });

  it('prevents case variants from reading or replacing the same profile', () => {
    saveProfile('Team', { email: 'original@example.org' }, { env });
    assert.throws(() => saveProfile('team', { email: 'other@example.org' }, { env }), /case/);
    assert.throws(() => resolveProfile('TEAM', env), /case/);
    assert.equal(resolveProfile('Team', env).email, 'original@example.org');
  });

  it('creates multiple profiles with auto-incremented ports and isolated bwDataDir', () => {
    const p1 = saveProfile('personal', {
      serverUrl: 'https://vault.example.com',
      email: 'alice@example.com',
      bwDataDir: null, // adopt default bw data dir
    }, { setDefault: true, env });

    const p2 = saveProfile('work', {
      serverUrl: 'https://vault.company.example',
      email: 'alice@company.example',
    }, { env });

    assert.equal(p1.port, DEFAULT_PORT);
    assert.equal(p1.isDefault, true);
    assert.equal(p1.bwDataDir, null);

    assert.equal(p2.port, DEFAULT_PORT + 1);
    assert.equal(p2.isDefault, false);
    assert.equal(p2.bwDataDir, path.join(tmpDir, 'bw-data', 'work'));
    assert.equal(allocateNextPort(env), DEFAULT_PORT + 2);

    const all = listProfiles(env);
    assert.deepEqual(all.map((p) => p.name), ['personal', 'work']);

    // Default resolves to personal
    assert.equal(resolveProfile(null, env).name, 'personal');
    // Explicit profile resolves to work
    assert.equal(resolveProfile('work', env).port, DEFAULT_PORT + 1);
    // Env var overrides default
    assert.equal(resolveProfile(null, { ...env, BW_AGENT_PROFILE: 'work' }).name, 'work');
  });

  it('only uses standalone overrides when no named profile was selected', () => {
    const standalone = { ...env, VW_PORT: '19999' };
    assert.equal(resolveProfile(null, standalone).port, 19999);
    assert.throws(() => resolveProfile('typo', standalone), /Profile unavailable/);
    const file = saveProfile('work', { email: 'test@example.org' }, { env }).configPath;
    assert.throws(() => resolveProfile('typo', { ...env, VW_CONFIG_FILE: file }), /Profile unavailable/);
    fs.unlinkSync(file);
    assert.throws(() => resolveProfile(null, standalone), /Profile unavailable/);
  });

  it('supports BW_AGENT_* and legacy VW_* env overrides', () => {
    saveProfile('personal', {
      serverUrl: 'https://vault.example.com',
      email: 'alice@example.com',
      port: 18087,
    }, { setDefault: true, env });

    const overridden = resolveProfile(null, {
      ...env,
      VW_PORT: '19999',
      BW_AGENT_EMAIL: 'override@example.com',
    });
    assert.equal(overridden.port, 19999);
    assert.equal(overridden.email, 'override@example.com');
  });
});
