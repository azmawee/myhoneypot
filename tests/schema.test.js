const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const schema = require('../assets/schema.js');
const samplePath = path.join(__dirname, '..', 'data', 'sample-api.json');
const sample = JSON.parse(fs.readFileSync(samplePath, 'utf8'));

test('sample snapshot matches schema v1', () => {
  assert.deepEqual(schema.validate(sample), []);
});

test('sample snapshot keeps required legacy fields', () => {
  const legacy = ['schema_version', 'totals', 'owasp', 'attack_types', 'countries', 'top_sources', 'recent', 'lures'];
  for (const key of legacy) {
    assert.ok(Object.prototype.hasOwnProperty.call(sample, key), key);
  }
});

test('malformed payload is rejected', () => {
  const errors = schema.validate({ schema_version: 1, totals: 'bad' });
  assert.ok(errors.includes('totals must be an object'));
  assert.ok(errors.some((error) => error.startsWith('missing field:')));
});

test('non-object payload is rejected', () => {
  assert.deepEqual(schema.validate(null), ['payload must be an object']);
});

test('invalid JSON string cannot become a valid payload', () => {
  assert.throws(() => JSON.parse('{"schema_version":1,'));
  assert.deepEqual(schema.validate('{"schema_version":1,'), ['payload must be an object']);
});

test('unsupported classification enum is rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.classification_basis = 'verified-exploit';
  assert.ok(schema.validate(payload).includes('classification_basis has an unsupported value'));
});

test('invalid timestamp format is rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.generated_at = '28 Nov 2026 17:20 UTC';
  assert.ok(schema.validate(payload).some((error) => error.startsWith('invalid timestamp: generated_at')));
});

test('private field is rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.totals.ip = '203.0.113.1';
  assert.ok(schema.validate(payload).some((error) => error.startsWith('private field exposed: totals.ip')));
});

test('public privacy field aliases are rejected', () => {
  const fields = ['session_key', 'token', 'tokens', 'evidence', 'credential', 'credentials', 'username', 'usernames', 'authorization', 'email', 'cookie'];
  for (const field of fields) {
    const payload = JSON.parse(JSON.stringify(sample));
    payload.totals[field] = 'private';
    assert.ok(schema.validate(payload).some((error) => error === 'private field exposed: totals.' + field), field);
  }
});

test('submission lure aliases are rejected', () => {
  const fields = ['password_raw', 'pass1', 'pass2', 'db_password', 'submission_id', 'body_preview'];
  for (const field of fields) {
    const payload = JSON.parse(JSON.stringify(sample));
    if (!Array.isArray(payload.admin_activity) || payload.admin_activity.length === 0) {
      payload.admin_activity = [{}];
    }
    payload.admin_activity[0][field] = 'private';
    assert.ok(schema.validate(payload).some((error) => error === 'private field exposed: admin_activity[0].' + field), field);
  }
});

test('derived intent counts validate without raw submission fields', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  if (!Array.isArray(payload.admin_activity) || payload.admin_activity.length === 0) {
    payload.admin_activity = [{}];
  }
  payload.admin_activity[0].intent_counts = { credential_attempt: 2 };
  assert.deepEqual(schema.validate(payload), []);
});

test('hall of fame rank validates only as 1..10', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.admin_activity[0].hall_rank = 10;
  assert.deepEqual(schema.validate(payload), []);
  payload.admin_activity[0].hall_rank = 11;
  assert.ok(schema.validate(payload).includes('admin_activity[0].hall_rank must be 1..10'));
});

test('admin activity stays capped at 30 rows', () => {
  assert.ok(Array.isArray(sample.admin_activity));
  assert.ok(sample.admin_activity.length <= 30);
});
