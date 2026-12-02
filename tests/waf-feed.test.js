const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const schema = require('../assets/waf-schema.js');
const root = path.join(__dirname, '..');
const sample = JSON.parse(fs.readFileSync(path.join(root, 'data', 'sample-waf-feed.json'), 'utf8'));

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

test('sample WAF feed validates', () => {
  assert.deepEqual(schema.validate(sample), []);
  assert.equal(sample.schema_version, 1);
  assert.equal(sample.feed, 'waf-trends');
});

test('WAF feed rejects private fields', () => {
  const bad = clone(sample);
  bad.rules[0].user_agent = 'test-agent';
  const errors = schema.validate(bad);
  assert.ok(errors.some((error) => error.indexOf('private field exposed: rules[0].user_agent') === 0));
});

test('WAF feed rejects privacy field aliases', () => {
  const fields = ['session_key', 'token', 'tokens', 'evidence', 'credential', 'credentials', 'username', 'usernames', 'authorization', 'email', 'cookie'];
  for (const field of fields) {
    const bad = clone(sample);
    bad.rules[0][field] = 'private';
    const errors = schema.validate(bad);
    assert.ok(errors.some((error) => error === 'private field exposed: rules[0].' + field), field);
  }
});

test('WAF feed rejects submission lure aliases', () => {
  const fields = ['password_raw', 'pass1', 'pass2', 'db_password', 'submission_id', 'body_preview'];
  for (const field of fields) {
    const bad = clone(sample);
    bad.rules[0][field] = 'private';
    const errors = schema.validate(bad);
    assert.ok(errors.some((error) => error === 'private field exposed: rules[0].' + field), field);
  }
});

test('WAF feed challenge needs critical and count', () => {
  const bad = clone(sample);
  bad.rules[0].action = 'challenge';
  bad.rules[0].critical = 0;
  bad.rules[0].count = 19;
  const errors = schema.validate(bad);
  assert.ok(errors.some((error) => error === 'rules[0].challenge requires a critical signal'));
  assert.ok(errors.some((error) => error === 'rules[0].challenge requires count >= 20'));
});

test('cumulative signals cannot carry a recent count or delta', () => {
  const bad = clone(sample);
  bad.signals[0].basis = 'cumulative';
  bad.signals[0].recent = 0;
  const errors = schema.validate(bad);
  assert.ok(errors.some((error) => error === 'signals[0].recent must be null when basis is cumulative'));
});

test('windowed signals cannot drop the recent count', () => {
  const bad = clone(sample);
  bad.signals[0].basis = 'window';
  bad.signals[0].recent = null;
  const errors = schema.validate(bad);
  assert.ok(errors.some((error) => error === 'signals[0].recent must be a non-negative number'));
});

test('cumulative rules must not expire', () => {
  const bad = clone(sample);
  bad.rules[0].basis = 'cumulative';
  bad.rules[0].expires_at = '2026-12-01T15:00:00+00:00';
  const errors = schema.validate(bad);
  assert.ok(errors.some((error) => error === 'rules[0].expires_at must be null when basis is cumulative'));
});

test('top_countries only accepts country codes with counts', () => {
  const bad = clone(sample);
  bad.signals[0].top_countries = { my: 3, MY: 4 };
  const errors = schema.validate(bad);
  assert.ok(errors.some((error) => error === 'signals[0].top_countries has an invalid country code'));
  bad.signals[0].top_countries = { MY: 'many' };
  assert.ok(schema.validate(bad).some((error) => error === 'signals[0].top_countries.MY must be a non-negative number'));
});

test('WAF feed rejects unknown top level field', () => {
  const bad = clone(sample);
  bad.raw_path = '/secret';
  assert.ok(schema.validate(bad).includes('unknown field: raw_path'));
});

test('WAF feed rejects unknown signal field', () => {
  const bad = clone(sample);
  bad.signals[0].surprise = true;
  assert.ok(schema.validate(bad).some((error) => error.startsWith('unknown field: signals[0].surprise')));
});

test('WAF feed likely_self must be boolean', () => {
  const bad = clone(sample);
  bad.rules[0].likely_self = 'yes';
  assert.ok(schema.validate(bad).includes('rules[0].likely_self must be a boolean'));
});

test('WAF feed revoked_truncated must be boolean', () => {
  const bad = clone(sample);
  bad.revoked_truncated = 'no';
  assert.ok(schema.validate(bad).includes('revoked_truncated must be a boolean'));
});

test('live WAF feed validates when explicitly requested', async (context) => {
  const url = process.env.MYHONEYPOT_LIVE_WAF_URL;
  if (!url) {
    context.skip('set MYHONEYPOT_LIVE_WAF_URL to enable live validation');
    return;
  }
  const response = await fetch(url);
  assert.equal(response.ok, true);
  const data = await response.json();
  assert.deepEqual(schema.validate(data), []);
});
