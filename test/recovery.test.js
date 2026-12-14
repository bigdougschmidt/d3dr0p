import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { recoveryCode, secretFromCode } from '../src/recovery.js';

test('a recovery code gives back the secret it was made from', () => {
  for (let i = 0; i < 500; i += 1) {
    const secret = new Uint8Array(randomBytes(32));
    const code = recoveryCode(secret);
    assert.match(code, /^([A-Z2-7]{4} ){12}[A-Z2-7]{4}$/);
    assert.deepEqual(secretFromCode(code), secret);
    assert.deepEqual(secretFromCode(code.toLowerCase().replace(/ /g, '-')), secret);
    assert.deepEqual(secretFromCode(`  ${code.replace(/ /g, '\n').replace(/O/g, '0').replace(/I/g, '1')} `), secret);
  }
  assert.deepEqual(secretFromCode(recoveryCode(new Uint8Array(32))), new Uint8Array(32));
  assert.deepEqual(secretFromCode(recoveryCode(new Uint8Array(32).fill(255))), new Uint8Array(32).fill(255));
  assert.equal(recoveryCode(new Uint8Array(32)), Array(13).fill('AAAA').join(' '));
});

test('what is not a recovery code is refused', () => {
  const code = recoveryCode(new Uint8Array(randomBytes(32)));
  assert.equal(secretFromCode(''), null);
  assert.equal(secretFromCode(null), null);
  assert.equal(secretFromCode(code.slice(0, -1)), null);
  assert.equal(secretFromCode(`${code}A`), null);
  assert.equal(secretFromCode(code.replace(/.$/, '9')), null);
  assert.equal(secretFromCode(code.replace(/.$/, '!')), null);
  // the last character carries one bit of the secret and four that are always empty
  assert.equal(secretFromCode(`${code.slice(0, -1)}B`), null);
  assert.notEqual(secretFromCode(`${code.slice(0, -1)}A`), null);
  assert.notEqual(secretFromCode(`${code.slice(0, -1)}Q`), null);
  assert.throws(() => recoveryCode(new Uint8Array(31)));
  assert.throws(() => recoveryCode('x'.repeat(32)));
});
