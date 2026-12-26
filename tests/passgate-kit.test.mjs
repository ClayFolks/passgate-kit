// PassGate Kit tests - crypto compatibility, presets, and Pro license gating.
// Made by Farbod Yekta.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const W = require(path.join(root, 'web/passgate-web.js'));
const L = require(path.join(root, 'web/license-core.js'));
const presets = JSON.parse(fs.readFileSync(path.join(root, 'data/presets.json'), 'utf8'));

test('presets are copied to web and describe 5 styles and 4 levels', () => {
  assert.equal(fs.readFileSync(path.join(root, 'data/presets.json'), 'utf8'), fs.readFileSync(path.join(root, 'web/data/presets.json'), 'utf8'));
  assert.deepEqual(presets.styles.map((s) => s.id), ['glass', 'pinpad', 'terminal', 'corporate', 'curtain']);
  assert.deepEqual(presets.levels.map((l) => l.id), [1, 2, 3, 4]);
  assert.deepEqual(presets.styles.filter((s) => s.tier === 'free').map((s) => s.id), ['glass', 'pinpad']);
  assert.deepEqual(presets.levels.filter((l) => l.tier === 'free').map((l) => l.id), [1, 2]);
});

test('level 2 PBKDF2 credential matches Node hashlib output', async () => {
  const c = presets.policies.find((p) => p.id === 'members-hash').credential;
  const expected = crypto.pbkdf2Sync('correct horse', Buffer.from(c.salt, 'hex'), c.iterations, 32, 'sha256').toString('hex');
  assert.equal(c.hash, expected);
  assert.equal(await W.verifySecret('correct horse', c), true);
  assert.equal(await W.verifySecret('wrong', c), false);
});

test('salted sha256 credential works', async () => {
  const c = await W.hashSecret('abc', { algorithm: 'sha256' });
  assert.equal(await W.verifySecret('abc', c), true);
  assert.equal(await W.verifySecret('abd', c), false);
});

test('level 3 roles resolve', async () => {
  const roles = presets.policies.find((p) => p.id === 'team-roles').roles;
  const found = [];
  for (const r of roles) if (await W.verifySecret('EDIT-2026', r.credential)) found.push(r.role);
  assert.deepEqual(found, ['editor']);
});

test('level 4 vault decrypts and rejects wrong password', async () => {
  const v = presets.policies.find((p) => p.id === 'secret-vault').vault;
  assert.match(await W.open(v, 'vault-pass'), /Vault opened/);
  await assert.rejects(() => W.open(v, 'wrong'));
  const sealed = await W.seal({ a: 1 }, 'pw', { iterations: 10000 });
  assert.equal(await W.open(sealed, 'pw'), '{"a":1}');
});

test('session tokens sign, verify, and expire', () => {
  const t = W.issueToken({ role: 'admin' }, 'secret', 60);
  const v = W.verifyToken(t, 'secret');
  assert.equal(v.ok, true);
  assert.equal(v.claims.role, 'admin');
  assert.equal(W.verifyToken(t, 'nope').ok, false);
  const expired = W.issueToken({ role: 'admin' }, 'secret', -5);
  assert.equal(W.verifyToken(expired, 'secret').reason, 'expired');
});

test('PGK license keys and All-Access keys validate for passgate-kit', () => {
  assert.equal(L.PRODUCTS.PGK.slug, 'passgate-kit');
  const k = L.buildKey('PGK', 'ABCD2345');
  assert.equal(L.validate(k, 'passgate-kit').ok, true);
  const all = L.buildKey('ALL', 'ABCD2345');
  assert.equal(L.validate(all, 'PGK').scope, 'all');
  const other = L.buildKey('HOL', 'ABCD2345');
  assert.equal(L.validate(other, 'PGK').reason, 'wrong-app');
});

test('attribution rules', () => {
  for (const f of ['README.md', 'LICENSE', 'package.json', 'packages/react-native/package.json']) {
    assert.doesNotMatch(fs.readFileSync(path.join(root, f), 'utf8'), /Farbod|Yekta/);
  }
  assert.match(fs.readFileSync(path.join(root, 'LICENSE'), 'utf8'), /Copyright \(c\) 2026 ClayFolks/);
  assert.match(fs.readFileSync(path.join(root, 'web/manifest.webmanifest'), 'utf8'), /Made by Farbod Yekta\./);
  assert.match(fs.readFileSync(path.join(root, 'packages/react-native/app.json'), 'utf8'), /Made by Farbod Yekta\./);
});
