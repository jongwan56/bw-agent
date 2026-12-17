import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  baseDomain,
  collectSecrets,
  createRedactingWriter,
  generateStrongPassword,
  matchUri,
  normalizeFields,
  redactText,
  toSafeMetadata,
} from '../src/sanitize.mjs';

describe('baseDomain', () => {
  it('handles standard domains and subdomains', () => {
    assert.equal(baseDomain('app.github.com'), 'github.com');
    assert.equal(baseDomain('sub.deep.example.org.'), 'example.org');
    assert.equal(baseDomain('localhost'), 'localhost');
  });

  it('separates private suffix tenants and distinct IP addresses', () => {
    for (const [a, b] of [['a.github.io', 'b.github.io'], ['10.0.1.2', '192.168.1.2']]) {
      assert.equal(matchUri('https://' + a, { uri: 'https://' + b }), null);
    }
  });

  it('handles two-part country-code TLDs', () => {
    assert.equal(baseDomain('login.nid.naver.co.kr'), 'naver.co.kr');
    assert.equal(baseDomain('portal.bank.or.kr'), 'bank.or.kr');
    assert.equal(baseDomain('shop.example.co.uk'), 'example.co.uk');
  });
});

describe('matchUri', () => {
  it('matches default base domain and host', () => {
    assert.equal(matchUri('https://app.example.com/login', { uri: 'https://app.example.com', match: null }), 'host');
    assert.equal(matchUri('https://admin.example.com/login', { uri: 'https://app.example.com', match: 0 }), 'domain');
    assert.equal(matchUri('https://other.com', { uri: 'https://app.example.com', match: 0 }), null);
  });

  it('respects host, startsWith, exact, regex, and never match types', () => {
    assert.equal(matchUri('https://app.example.com:8443/x', { uri: 'https://app.example.com:8443', match: 1 }), 'host');
    assert.equal(matchUri('https://other.example.com/x', { uri: 'https://app.example.com', match: 1 }), null);
    assert.equal(matchUri('https://app.example.com/admin/users', { uri: 'https://app.example.com/admin', match: 2 }), 'startsWith');
    assert.equal(matchUri('https://app.example.com/admin', { uri: 'https://app.example.com/admin', match: 3 }), 'exact');
    assert.equal(matchUri('https://app.example.com/admin/2', { uri: 'https://app.example.com/admin', match: 3 }), null);
    assert.equal(matchUri('https://app.example.com/v2/auth', { uri: '^https://app\\.example\\.com/v\\d+/auth$', match: 4 }), 'regex');
    assert.equal(matchUri('https://app.example.com', { uri: 'https://app.example.com', match: 5 }), null);
  });
});

describe('toSafeMetadata', () => {
  it('omits all secret values and includes org/collection metadata', () => {
    const item = {
      id: 'item-1',
      type: 1,
      name: 'Production AWS',
      organizationId: 'org-1',
      collectionIds: ['col-1', 'col-2'],
      folderId: null,
      notes: 'top-secret-notes',
      login: {
        username: 'ops@example.com',
        password: 'SuperSecretPassword!123',
        totp: 'JBSWY3DPEHPK3PXP',
        uris: [
          { uri: 'https://user:fixture@console.aws.amazon.com:8443/private?q=fixture#fragment' },
          { uri: 'https://regex.example/path', match: 4 },
          { uri: 'custom://fixture' }, { uri: 'invalid' },
        ],
        fido2Credentials: [{ rpId: 'aws.amazon.com', userName: 'ops', keyValue: 'PRIVATE_KEY_DER' }],
      },
      fields: [
        { name: 'Account ID', value: '123456789012', type: 0 },
        { name: 'API Secret', value: 'sk_live_very_secret', type: 1 },
      ],
    };

    const meta = toSafeMetadata(item, {
      matchKind: 'host',
      orgMap: new Map([['org-1', 'Acme']]),
      collectionMap: new Map([['col-1', 'Infra'], ['col-2', 'Ops']]),
    });

    const serialized = JSON.stringify(meta);
    assert.ok(!serialized.includes('SuperSecretPassword!123'));
    assert.ok(!serialized.includes('JBSWY3DPEHPK3PXP'));
    assert.ok(!serialized.includes('PRIVATE_KEY_DER'));
    assert.ok(!serialized.includes('sk_live_very_secret'));
    assert.ok(!serialized.includes('top-secret-notes'));

    assert.deepEqual(meta.uris, ['https://console.aws.amazon.com:8443']);
    assert.equal(meta.organizationName, 'Acme');
    assert.deepEqual(meta.collectionNames, ['Infra', 'Ops']);
    assert.equal(meta.hasPassword, true);
    assert.equal(meta.hasTotp, true);
    assert.equal(meta.match, 'host');
    assert.deepEqual(meta.passkeys, [{ rpId: 'aws.amazon.com', userName: 'ops' }]);
    assert.deepEqual(meta.fieldNames, [
      { name: 'Account ID', type: 'text' },
      { name: 'API Secret', type: 'hidden' },
    ]);
  });
});

describe('collectSecrets & redaction', () => {
  it('redacts secrets even when split across multiple stream chunks', () => {
    const item = {
      type: 1,
      login: { password: 'MyVerySecretPassword99!', totp: 'SECRET_TOTP_SEED' },
      fields: [{ name: 'Token', value: 'tok_chunk_split_test', type: 1 }],
    };
    const secrets = collectSecrets(item, '654321');
    assert.ok(secrets.includes('MyVerySecretPassword99!'));
    assert.ok(secrets.includes('tok_chunk_split_test'));
    assert.ok(secrets.includes('654321'));

    let output = '';
    const writer = createRedactingWriter((s) => { output += s; }, secrets);
    const full = 'header MyVerySecretPassword99! mid tok_chunk_split_test otp=654321 tail';
    // Feed 3 bytes at a time to force chunk splits across every secret.
    for (let i = 0; i < full.length; i += 3) {
      writer.write(full.slice(i, i + 3));
    }
    writer.end();

    assert.equal(output, 'header [REDACTED] mid [REDACTED] otp=[REDACTED] tail');
  });

  it('covers overlapping, escaped and short values at every UTF-8 split', () => {
    const secrets = collectSecrets({
      type: 1, notes: '가나다', login: { password: 'xy' },
      fields: [{ type: 0, value: '나다라' }, { type: 1, value: 'a"b' }],
    });
    const data = Buffer.from('앞 가나다라 xy ' + JSON.stringify('a"b') + ' 뒤');
    for (let i = 0; i <= data.length; i++) {
      let output = '';
      const writer = createRedactingWriter(s => { output += s; }, secrets);
      writer.write(data.subarray(0, i));
      writer.write(data.subarray(i));
      writer.end();
      assert.equal(output, '앞 [REDACTED] [REDACTED] "[REDACTED]" 뒤');
    }
    assert.equal(redactText('unmodified', []), 'unmodified');
  });

  it('redacts plain strings with redactText', () => {
    assert.equal(redactText('pw=secret1234', ['secret1234']), 'pw=[REDACTED]');
  });
});

describe('generateStrongPassword & normalizeFields', () => {
  it('generates passwords meeting requested length and character classes', () => {
    const pw = generateStrongPassword({ length: 28 });
    assert.equal(pw.length, 28);
    assert.match(pw, /[a-z]/);
    assert.match(pw, /[A-Z]/);
    assert.match(pw, /[0-9]/);
    assert.match(pw, /[!@#$%^&*()\-_=+\[\]{}]/);

    const noSpecial = generateStrongPassword({ length: 20, special: false });
    assert.equal(noSpecial.length, 20);
    assert.match(noSpecial, /^[a-zA-Z0-9]+$/);
  });

  it('rejects malformed or out-of-range password options', () => {
    for (const length of ['invalid', null, 11, 12.5, 129, NaN, Infinity]) {
      assert.throws(() => generateStrongPassword({ length }));
    }
    assert.equal(generateStrongPassword().length, 24);
    assert.equal(generateStrongPassword({ length: 128 }).length, 128);
  });

  it('normalizes custom fields', () => {
    assert.throws(() => normalizeFields([{ name: 'bad', type: 'unsupported' }]), /field type/);
    assert.deepEqual(normalizeFields([
      { name: 'Key', value: 'val', type: 'hidden' },
      { name: 'Env', value: 'prod', type: 'text' },
    ]), [
      { name: 'Key', value: 'val', type: 1, linkedId: null },
      { name: 'Env', value: 'prod', type: 0, linkedId: null },
    ]);
  });
});
