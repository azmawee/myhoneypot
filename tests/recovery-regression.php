<?php
declare(strict_types=1);

$root = (string) getenv('FREEBSDMY_ROOT');
if ($root === '' || !is_dir($root)) {
    fwrite(STDERR, "FREEBSDMY_ROOT must point to a local freebsd.my checkout\n");
    exit(1);
}

function hp_recovery_test_assert(bool $ok, string $message): void
{
    if (!$ok) {
        fwrite(STDERR, 'FAIL: ' . $message . "\n");
        exit(1);
    }
}

function hp_recovery_test_remove(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    $items = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($items as $item) {
        $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
    }
    rmdir($dir);
}

$storage = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hp-recovery-' . bin2hex(random_bytes(6));
mkdir($storage . '/logs', 0777, true);
putenv('HP_STORAGE=' . $storage);

require_once $root . '/kijang/inc/bootstrap.php';
require_once $root . '/kijang/inc/public-data.php';

$missing = hp_public_data();
hp_recovery_test_assert(is_array($missing), 'missing cache still returns payload');
hp_recovery_test_assert(isset($missing['totals']), 'missing cache has totals');
hp_recovery_test_assert((int) ($missing['totals']['hits'] ?? -1) === 0, 'missing cache starts at zero hits');

$cacheFile = $storage . '/honeypot-cache.json';
file_put_contents($cacheFile, '{"broken":');
$corrupt = hp_public_data();
hp_recovery_test_assert(is_array($corrupt), 'corrupt cache still returns payload');
hp_recovery_test_assert((int) ($corrupt['totals']['hits'] ?? -1) === 0, 'corrupt cache falls back to zero');

$cache = [
    'generated_at' => '2026-12-21T16:00:09+00:00',
    'totals' => ['hits' => 5, 'unique_sources' => 1, 'weak_logins' => 0, 'panel_access' => 0],
    'admin_activity' => [[
        'ts' => '2026-12-04T05:00:00+00:00',
        'ts_raw' => '2026-12-04T05:45:51+00:00',
        'host_id' => 'd6aee7851530',
        'country' => 'NZ',
        'summary' => 'Buka Tools > Alat',
        'events' => 20,
        'sessions' => 2,
        'severity' => 'high',
        'behavior' => 'Tidak pasti',
        'behavior_confidence' => 'rendah',
        'intent_counts' => [],
    ]],
];
file_put_contents($cacheFile, json_encode($cache));
$data = hp_public_data();
$activity = is_array($data['admin_activity'] ?? null) ? $data['admin_activity'] : [];
hp_recovery_test_assert(isset($activity[0]), 'admin activity row is published');
hp_recovery_test_assert(!array_key_exists('ts_raw', $activity[0]), 'ts_raw never reaches public payload');
hp_recovery_test_assert(($activity[0]['ts'] ?? '') === '2026-12-04T05:00:00+00:00', 'admin activity timestamp stays rounded to hour');

hp_recovery_test_remove($storage);
echo "OK\n";
