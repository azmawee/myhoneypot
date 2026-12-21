<?php
declare(strict_types=1);

$root = (string) getenv('FREEBSDMY_ROOT');
if ($root === '' || !is_dir($root)) {
    fwrite(STDERR, "FREEBSDMY_ROOT must point to a local freebsd.my checkout\n");
    exit(1);
}

function hp_arcade_test_assert(bool $ok, string $message): void
{
    if (!$ok) {
        fwrite(STDERR, 'FAIL: ' . $message . "\n");
        exit(1);
    }
}

function hp_arcade_test_remove(string $dir): void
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

$storage = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hp-arcade-' . bin2hex(random_bytes(6));
mkdir($storage . '/logs', 0777, true);
putenv('HP_STORAGE=' . $storage);

require_once $root . '/wp-admin/inc/bootstrap.php';
require_once $root . '/kijang/inc/public-data.php';
require_once $root . '/kijang/inc/arcade/engine.php';

hp_arcade_test_assert(hp_arcade_sid_valid('0123456789abcdef'), 'valid 16 hex sid is accepted');
foreach (['../', '..\\..\\etc', '0123456789abcde', '0123456789abcdef0', '0123456789abcdeg', ''] as $bad) {
    hp_arcade_test_assert(!hp_arcade_sid_valid($bad), 'bad sid is rejected: ' . $bad);
}

$sid = '0123456789abcdef';
hp_arcade_test_assert(hp_arcade_dir_ready(), 'arcade dir is writable');
$corrupt = hp_arcade_session_path($sid);
file_put_contents($corrupt, '{"broken":');

$opened = hp_arcade_session_open($sid);
hp_arcade_test_assert($opened === null, 'corrupt state does not open');
hp_arcade_test_assert(file_get_contents($corrupt) === '', 'corrupt state is cleared');

$state = ['v' => 1, 'sid' => $sid, 'level' => 1, 'score' => 0];
hp_arcade_test_assert(hp_arcade_session_store($sid, $state), 'new state writes after corrupt state');
$reopened = hp_arcade_session_open($sid);
hp_arcade_test_assert(is_array($reopened) && ($reopened['state']['sid'] ?? '') === $sid, 'clean state opens again');
if (is_array($reopened) && isset($reopened['handle']) && is_resource($reopened['handle'])) {
    fclose($reopened['handle']);
}

$escaped = hp_public_escape('"><img src=x onerror=alert(1)><script>x</script>');
hp_arcade_test_assert(strpos($escaped, '<script>') === false, 'script tag is escaped');
hp_arcade_test_assert(strpos($escaped, '<img') === false, 'image tag is escaped');
hp_arcade_test_assert(strpos($escaped, '&lt;script&gt;') !== false, 'escaped script text remains readable');

hp_arcade_test_remove($storage);
echo "OK\n";
