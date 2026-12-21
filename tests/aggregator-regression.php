<?php
declare(strict_types=1);

$root = (string) getenv('FREEBSDMY_ROOT');
if ($root === '' || !is_dir($root)) {
    fwrite(STDERR, "FREEBSDMY_ROOT must point to a local freebsd.my checkout\n");
    exit(1);
}

require_once $root . '/wp-admin/inc/bootstrap.php';
require_once $root . '/wp-admin/inc/public-data.php';

function hp_assert_true(bool $ok, string $message): void
{
    if (!$ok) {
        fwrite(STDERR, 'FAIL: ' . $message . "\n");
        exit(1);
    }
}

$label = hp_public_attack_label('Command Injection');
hp_assert_true($label === 'Command Injection Attempt', 'legacy attack label is normalized');

$row = hp_public_normalize_attack_row(['top_attack' => 'Command Injection', 'attack_type' => 'Command Injection']);
hp_assert_true($row['top_attack'] === 'Command Injection Attempt', 'top_attack is normalized');
hp_assert_true($row['attack_type'] === 'Command Injection Attempt', 'attack_type is normalized');

$source = hp_public_whitelist_sources([[
    'host_id' => 'abc123',
    'ip' => '203.0.113.10',
    'cf_ip' => '203.0.113.10',
    'cves' => ['CVE-2026-0001'],
    'tags' => ['scanner'],
    'confidence' => 'high',
    'hits' => 4,
    'score' => 12,
]])[0];
foreach (['ip', 'cf_ip', 'cves', 'tags', 'confidence'] as $key) {
    hp_assert_true(!array_key_exists($key, $source), $key . ' is not published');
}
hp_assert_true($source['host_id'] === 'abc123', 'host_id survives whitelist');

$event = hp_public_whitelist_events([[
    'ts' => '2026-11-28T16:39:24+00:00',
    'country' => 'MY',
    'attack_type' => 'Command Injection',
    'evidence' => 'secret evidence',
    'password' => 'secret password',
    'username' => 'admin',
]])[0];
foreach (['evidence', 'password', 'username'] as $key) {
    hp_assert_true(!array_key_exists($key, $event), $key . ' is not published');
}
hp_assert_true($event['attack_type'] === 'Command Injection Attempt', 'event attack_type is normalized');

$minute = hp_round_time('2026-11-28T16:39:24+00:00', 'minute');
$hour = hp_round_time('2026-11-28T16:39:24+00:00', 'hour');
hp_assert_true($minute === '2026-11-28T16:39:00+00:00', 'minute bucket is stable');
hp_assert_true($hour === '2026-11-28T16:00:00+00:00', 'hour bucket is stable');

$counts = hp_public_whitelist_counts(['MY' => 3, 'ip=203.0.113.10' => 1]);
hp_assert_true($counts['MY'] === 3, 'country count survives whitelist');
hp_assert_true(!array_key_exists('ip=203.0.113.10', $counts), 'raw IP pattern is dropped');

$publicSource = (string) file_get_contents($root . '/kijang/inc/public-data.php');
hp_assert_true(strpos($publicSource, "'ts_raw'") === false, 'public data never emits ts_raw');
$dashboardSource = (string) file_get_contents($root . '/serangan/index.php');
hp_assert_true(strpos($dashboardSource, 'ts_raw') === false, 'dashboard does not depend on public ts_raw');

echo "OK\n";
