<?php
declare(strict_types=1);

$root = (string) getenv('FREEBSDMY_ROOT');
if ($root === '' || !is_dir($root)) {
    fwrite(STDERR, "FREEBSDMY_ROOT must point to a local freebsd.my checkout\n");
    exit(1);
}

function hp_sso_test_assert(bool $ok, string $message): void
{
    if (!$ok) {
        fwrite(STDERR, 'FAIL: ' . $message . "\n");
        exit(1);
    }
}

function hp_sso_test_remove(string $dir): void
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

$index = $root . '/internal/ops/sso/index.php';
$login = $root . '/internal/ops/sso/login.php';
$helper = $root . '/kijang/inc/sso.php';
foreach ([$index, $login, $helper] as $file) {
    hp_sso_test_assert(is_file($file), basename($file) . ' exists');
}

$indexSource = (string) file_get_contents($index);
$loginSource = (string) file_get_contents($login);
$helperSource = (string) file_get_contents($helper);

hp_sso_test_assert(strpos($indexSource, 'noindex, nofollow') !== false, 'sso page is noindex');
hp_sso_test_assert(strpos($indexSource, 'honeypot') !== false, 'sso page declares honeypot');
hp_sso_test_assert(strpos($indexSource, 'name="opcode"') !== false, 'sso form uses operator code');
hp_sso_test_assert(strpos($indexSource, 'type="password"') === false, 'sso form has no password field');
hp_sso_test_assert(strpos($loginSource, '$_POST') === false && strpos($loginSource, '$_GET') === false, 'sso submit never reads form values');
hp_sso_test_assert(strpos($loginSource, 'password') === false, 'sso handler has no password handling');
hp_sso_test_assert(strpos($loginSource, 'hp_sso_log(\'submit\'') !== false, 'sso submit logs intent only');
hp_sso_test_assert(strpos($helperSource, "'lure' => 'decoy-sso'") !== false, 'sso events use decoy-sso lure');

foreach (['.well-known/security.txt', 'sitemap.xml', 'wp-content/debug-2026-12.txt', 'kijang/inc/lures.php'] as $file) {
    $source = (string) file_get_contents($root . '/' . $file);
    hp_sso_test_assert(strpos($source, '/internal/ops/sso/') !== false, $file . ' points to sso portal');
}

$storage = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hp-sso-' . bin2hex(random_bytes(6));
mkdir($storage . '/logs', 0777, true);
putenv('HP_STORAGE=' . $storage);
require_once $root . '/kijang/inc/decoy-bootstrap.php';
require_once $helper;

hp_sso_test_assert(hp_sso_enabled(), 'sso enabled by default');
hp_sso_test_assert(hp_sso_budget('test', 'a', 2), 'first sso budget allowed');
hp_sso_test_assert(hp_sso_budget('test', 'a', 2), 'second sso budget allowed');
hp_sso_test_assert(!hp_sso_budget('test', 'a', 2), 'third sso budget blocked');

hp_sso_log('view', ['result' => 'view']);
$logs = glob($storage . '/logs/*.jsonl') ?: [];
$logText = '';
foreach ($logs as $logFile) {
    $logText .= (string) file_get_contents($logFile);
}
hp_sso_test_assert(strpos($logText, 'decoy-sso') !== false, 'sso event is logged');

hp_sso_test_remove($storage);
echo "OK\n";
