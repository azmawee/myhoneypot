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
