const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const schema = require('../assets/schema.js');
const root = path.join(__dirname, '..');
const sample = JSON.parse(fs.readFileSync(path.join(root, 'data', 'sample-api.json'), 'utf8'));
const contract = fs.readFileSync(path.join(root, 'docs', 'data-contract.md'), 'utf8');

function contractFields() {
  const section = contract.split('Top level fields from `schema_version` 1 or 2:')[1].trim().split('\n\n')[0];
  return Array.from(section.matchAll(/^- `([^`]+)`$/gm), (match) => match[1]);
}

test('sample snapshot is API consistent', () => {
  assert.deepEqual(schema.validate(sample), []);
  assert.equal(sample.schema_version, 2);
});

test('data contract matches schema REQUIRED', () => {
  const fromContract = contractFields();
  const missing = schema.REQUIRED.filter((key) => !fromContract.includes(key));
  assert.deepEqual(missing, []);
});

test('live API validates when explicitly requested', async (context) => {
  const url = process.env.MYHONEYPOT_LIVE_API_URL;
  if (!url) {
    context.skip('set MYHONEYPOT_LIVE_API_URL to enable live validation');
    return;
  }
  const response = await fetch(url);
  assert.equal(response.ok, true);
  const data = await response.json();
  assert.deepEqual(schema.validate(data), []);
});
