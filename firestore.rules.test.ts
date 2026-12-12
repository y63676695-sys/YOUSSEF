import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const rulesContent = fs.readFileSync(path.resolve('firestore.rules'), 'utf8');
const blueprint = JSON.parse(fs.readFileSync(path.resolve('firebase-blueprint.json'), 'utf8'));

test('firestore.rules enforces default deny catch-all and rules_version 2', () => {
  assert.match(rulesContent, /rules_version\s*=\s*'2';/);
  assert.match(rulesContent, /match\s*\/\{document=\*\*\}\s*\{\s*allow read, write: if false;\s*\}/);
});

test('every collection in firebase-blueprint.json has a matching rule block', () => {
  const paths = Object.keys(blueprint.firestore);
  assert.ok(paths.length >= 8);
  assert.match(rulesContent, /match \/users\/\{userId\}/);
  assert.match(rulesContent, /match \/admins\/\{userId\}/);
  assert.match(rulesContent, /match \/conversations\/\{conversationId\}/);
  assert.match(rulesContent, /match \/messages\/\{messageId\}/);
  assert.match(rulesContent, /match \/projects\/\{projectId\}/);
  assert.match(rulesContent, /match \/apiKeys\/\{keyId\}/);
  assert.match(rulesContent, /match \/usageLogs\/\{logId\}/);
  assert.match(rulesContent, /match \/subscriptions\/\{userId\}/);
});

test('rules block unverified email spoofing, shadow fields, and get() inside allow list', () => {
  assert.match(rulesContent, /request\.auth\.token\.email_verified == true/);
  assert.match(rulesContent, /keys\(\)\.hasOnly\(/);
  assert.match(rulesContent, /affectedKeys\(\)\.hasOnly\(/);
  const listLines = rulesContent
    .split('\n')
    .filter((line) => line.includes('allow list:'));
  assert.ok(listLines.length >= 7);
  for (const line of listLines) {
    assert.equal(line.includes('get('), false, `allow list must not use get(): ${line}`);
    assert.equal(line.includes('exists('), false, `allow list must not use exists(): ${line}`);
  }
});
