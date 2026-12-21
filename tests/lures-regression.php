<?php
declare(strict_types=1);

$root = (string) getenv('FREEBSDMY_ROOT');
if ($root === '' || !is_dir($root)) {
    fwrite(STDERR, "FREEBSDMY_ROOT must point to a local freebsd.my checkout\n");
    exit(1);
}

function hp_assert_true(bool $ok, string $message): void
{
    if (!$ok) {
        fwrite(STDERR, 'FAIL: ' . $message . "\n");
        exit(1);
    }
}

require_once $root . '/kijang/inc/canary-token.php';
$lures = require $root . '/kijang/inc/lures.php';
$expected = [
    'malware-loader' => '/wp-content/uploads/2026/11/loader.php',
    'malware-thumb' => '/wp-content/uploads/2026/11/thumb.php',
    'malware-logo' => '/uploads/images/logo.php',
    'malware-payload' => '/tmp/payload.php',
    'malware-telemetry' => '/static/telemetry.php',
];

foreach ($expected as $key => $path) {
    hp_assert_true(isset($lures[$key]), $key . ' exists');
    hp_assert_true(($lures[$key]['path'] ?? '') === $path, $key . ' path matches');
    hp_assert_true(($lures[$key]['group'] ?? '') === 'Malware Artifact', $key . ' group matches');
    hp_assert_true(($lures[$key]['mode'] ?? '') === 'upload', $key . ' mode matches');
}

$realNames = ['c99', 'r57', 'b374k', 'wso'];
foreach ($expected as $key => $path) {
    $label = (string) ($lures[$key]['label'] ?? '');
    foreach ($realNames as $name) {
        hp_assert_true(stripos($label, $name) === false, $key . ' label is generic');
    }
}

$htaccess = (string) file_get_contents($root . '/.htaccess');
foreach (array_keys($expected) as $key) {
    hp_assert_true(strpos($htaccess, 'bait.php?lure=' . $key) !== false, $key . ' rewrite exists');
}

$bait = (string) file_get_contents($root . '/bait.php');
hp_assert_true(strpos($bait, "'Malware Artifact'") !== false, 'bait allows the new group');

$classify = (string) file_get_contents($root . '/wp-admin/inc/classify.php');
hp_assert_true(strpos($classify, 'Malware Artifact Upload') !== false, 'classifier handles artifact uploads');

echo "OK\n";
