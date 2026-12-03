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

test('schema version 2 payload validates', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.schema_version = 2;
  assert.deepEqual(schema.validate(payload), []);
});

test('journeys validate and cap steps at 10', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.journeys = [{ host_id: 'h_example', country: 'MY', hits: 5, step_count: 2, steps: ['dot-env', 'wp-login'], pattern: 'Opportunistic Scanner' }];
  assert.deepEqual(schema.validate(payload), []);
  payload.journeys[0].steps = Array.from({ length: 11 }, (_, index) => 'step-' + index);
  payload.journeys[0].step_count = 11;
  assert.ok(schema.validate(payload).includes('journeys[0].steps exceeds 10'));
});

test('behaviour labels require name, hosts, hits', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.behaviour = { hosts: 2, labels: [{ name: 'Automated Recon', hosts: 1, hits: 4 }], features: {} };
  assert.deepEqual(schema.validate(payload), []);
  payload.behaviour.labels = [{ name: 'Automated Recon', hosts: 'two' }];
  assert.ok(schema.validate(payload).includes('behaviour.labels[0] must have name, hosts, hits'));
});

test('repeat offenders require counts', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.repeat_offenders = [{ host_id: 'h_example', country: 'MY', sessions: 3, hits: 9 }];
  assert.deepEqual(schema.validate(payload), []);
  payload.repeat_offenders[0].sessions = null;
  assert.ok(schema.validate(payload).includes('repeat_offenders[0] must have host_id, sessions, hits'));
});

test('trend rows require ISO date and hits', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.trend = [{ date: '2026-11-30', hits: 120, critical: 3, top_types: ['Config / Secret Probe'] }];
  assert.deepEqual(schema.validate(payload), []);
  payload.trend[0].date = '30/11/2026';
  assert.ok(schema.validate(payload).includes('trend[0] must have date and hits'));
});

test('lure health status is limited to aktif or senyap', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.lure_health = [{ key: 'wp-login', status: 'aktif', hits: 4, silent_days: 0 }];
  assert.deepEqual(schema.validate(payload), []);
  payload.lure_health[0].status = 'mati';
  assert.ok(schema.validate(payload).includes('lure_health[0].status must be aktif or senyap'));
});

test('funnel stages require name, sources, pct', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.funnel = [{ name: 'Probe WordPress', sources: 20, pct: 50 }];
  assert.deepEqual(schema.validate(payload), []);
  payload.funnel[0].pct = 'half';
  assert.ok(schema.validate(payload).includes('funnel[0] must have name, sources, pct'));
});

test('velocity percentage stays within 0..100', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.velocity = { hosts: 10, consistent_pct: 42, median_interval_s: 15, buckets: {} };
  assert.deepEqual(schema.validate(payload), []);
  payload.velocity.consistent_pct = 140;
  assert.ok(schema.validate(payload).includes('velocity.consistent_pct must be 0..100'));
});

test('attck rows require technique id, basis, hits and sources', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.attck_version = 1;
  payload.attck = [{ id: 'T1595', name: 'Active Scanning', basis: 'observed', basis_note: 'Rule Scanner / Bot', hits: 21, sources: 9 }];
  assert.deepEqual(schema.validate(payload), []);
  payload.attck[0].basis = 'guess';
  assert.ok(schema.validate(payload).includes('attck[0].basis must be observed or likely'));
  payload.attck[0].basis = 'likely';
  payload.attck[0].id = '1595';
  assert.ok(schema.validate(payload).includes('attck[0].id must be an ATT&CK technique id'));
});

test('unknown top level field is rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.raw_path = '/secret';
  assert.ok(schema.validate(payload).includes('unknown field: raw_path'));
});

test('prototype pollution keys are rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.totals.constructor = 'x';
  assert.ok(schema.validate(payload).some((error) => error.startsWith('forbidden key: totals.constructor')));
});

test('deep nesting is rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  let node = payload.totals;
  for (let index = 0; index < 12; index += 1) {
    node.deep = {};
    node = node.deep;
  }
  assert.ok(schema.validate(payload).some((error) => error.startsWith('payload nesting too deep:')));
});

test('oversized payload is rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.totals.padding = new Array(50001).fill(0);
  assert.ok(schema.validate(payload).includes('payload too large'));
});

test('unknown nested field is rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.totals.surprise_metric = 1;
  assert.ok(schema.validate(payload).includes('unknown field: totals.surprise_metric'));
});

test('unknown field in array item is rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  if (!Array.isArray(payload.top_sources) || payload.top_sources.length === 0) {
    payload.top_sources = [{
      host_id: 'h_example',
      country: 'MY',
      hits: 1,
      critical: 0,
      first_seen: payload.generated_at,
      last_seen: payload.generated_at,
      owasp: 'A01',
      attack_type: 'Scanner / Bot'
    }];
  }
  payload.top_sources[0].surprise = true;
  assert.ok(schema.validate(payload).some((error) => error.startsWith('unknown field: top_sources[0].surprise')));
});

test('has_data must match totals.hits', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.has_data = !payload.has_data;
  assert.ok(schema.validate(payload).includes('has_data must match totals.hits'));
});

test('classification ledger must match totals', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.classification_ledger.attack += 1;
  assert.ok(schema.validate(payload).some((error) => error.startsWith('classification_ledger.attack must equal totals.attack_hits')));
});

test('lures_count must match lures length', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.lures_count += 1;
  assert.ok(schema.validate(payload).includes('lures_count must equal lures length'));
});

test('attack_sources cannot exceed unique_sources', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.totals.attack_sources = payload.totals.unique_sources + 1;
  assert.ok(schema.validate(payload).includes('attack_sources cannot exceed unique_sources'));
});

test('lure critical cannot exceed hits', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.lures[0].critical = payload.lures[0].hits + 1;
  assert.ok(schema.validate(payload).some((error) => error === 'lures[0].critical cannot exceed hits'));
});

test('journey step_count must match steps length', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  payload.journeys = [{ host_id: 'h_example', country: 'MY', hits: 2, step_count: 3, steps: ['a', 'b'], pattern: 'Scanner' }];
  assert.ok(schema.validate(payload).includes('journeys[0].step_count must equal steps length'));
});

test('privacy aliases with separators are rejected', () => {
  const fields = ['user-agent', 'userAgent', 'client_ip', 'clientIp', 'api-key'];
  for (const field of fields) {
    const payload = JSON.parse(JSON.stringify(sample));
    payload.totals[field] = 'private';
    assert.ok(
      schema.validate(payload).some((error) => error.startsWith('private field exposed: totals.' + field)),
      field
    );
  }
});

test('nested private field in array item is rejected', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  if (!Array.isArray(payload.top_sources) || payload.top_sources.length === 0) {
    payload.top_sources = [{ host_id: 'h_example', country: 'MY', hits: 1 }];
  }
  payload.top_sources[0].client_ip = '203.0.113.1';
  assert.ok(schema.validate(payload).some((error) => error.startsWith('private field exposed: top_sources[0].client_ip')));
});

test('internal score is no longer allowed in map rows', () => {
  const payload = JSON.parse(JSON.stringify(sample));
  const country = Object.keys(payload.map_countries || {})[0];
  assert.ok(country, 'sample map_countries must not be empty');
  payload.map_countries[country].score = 9;
  assert.ok(schema.validate(payload).some((error) => error.startsWith('unknown field: map_countries.' + country + '.score')));
});

test('snapshot_id is optional and must be a short hash', () => {
  const good = JSON.parse(JSON.stringify(sample));
  good.snapshot_id = '0123456789abcdef';
  assert.deepEqual(schema.validate(good), []);
  const bad = JSON.parse(JSON.stringify(sample));
  bad.snapshot_id = 'not-a-hash';
  assert.ok(schema.validate(bad).some((error) => error.startsWith('snapshot_id must be')));
});
