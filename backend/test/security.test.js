import test from 'node:test';
import assert from 'node:assert/strict';
import { hashAdminPassword, verifyAdminPassword } from '../src/passwords.js';

test('administrator passwords are hashed with Argon2id and can be verified', async () => {
  const hash = await hashAdminPassword('correct horse battery staple');
  assert.match(hash, /^\$argon2id\$/u);
  assert.equal(await verifyAdminPassword(hash, 'correct horse battery staple'), true);
});

test('administrator password verification rejects wrong passwords and malformed hashes', async () => {
  const hash = await hashAdminPassword('correct horse battery staple');
  assert.equal(await verifyAdminPassword(hash, 'incorrect password'), false);
  assert.equal(await verifyAdminPassword('not-a-password-hash', 'anything'), false);
});