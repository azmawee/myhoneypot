<?php
declare(strict_types=1);

$root = (string) getenv('FREEBSDMY_ROOT');
if ($root === '' || !is_dir($root)) {
    fwrite(STDERR, "FREEBSDMY_ROOT must point to a local freebsd.my checkout\n");
    exit(1);
}

function hp_agent_test_assert(bool $ok, string $message): void
{
    if (!$ok) {
        fwrite(STDERR, 'FAIL: ' . $message . "\n");
        exit(1);
    }
}

function hp_agent_test_remove(string $dir): void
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

$storage = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'hp-agent-' . bin2hex(random_bytes(6));
mkdir($storage . '/logs', 0777, true);
putenv('HP_STORAGE=' . $storage);
define('HP_DECOY', true);

require_once $root . '/kijang/inc/bootstrap.php';

hp_agent_test_assert(hp_agent_class_label('candidate') === 'Pra-agent', 'candidate maps to Pra-agent');
hp_agent_test_assert(hp_agent_class_label('trapped') === 'Pra-agent', 'legacy trapped maps to Pra-agent');
hp_agent_test_assert(hp_agent_reason_label('mcp_client') === 'Cuba Sambung MCP', 'mcp_client label');
foreach (['script_source', 'robots_violation', 'llm_rhythm', 'scripted_burst', 'ua_mismatch', 'spoofed_bot', 'canary_fast', 'a2a_client', 'oauth_client', 'admin_chain'] as $reason) {
    hp_agent_test_assert(hp_agent_reason_label($reason) !== $reason, $reason . ' has a label');
    hp_agent_test_assert(hp_agent_reason_hint($reason) !== '', $reason . ' has a hint');
}

$a = hp_agent_base_visitor_id('203.0.113.10', 'curl/8.0');
$b = hp_agent_base_visitor_id('203.0.113.10', 'python-httpx/0.27');
hp_agent_test_assert(strlen($a) === 8, 'visitor id is 8 hex');
hp_agent_test_assert($a === $b, 'non-browser user agents from one IP share a visitor id');
$c = hp_agent_base_visitor_id('203.0.113.10', 'Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0');
hp_agent_test_assert($c !== $a, 'browser user agent keeps its own id');
$d = hp_agent_base_visitor_id('203.0.113.11', 'curl/8.0');
hp_agent_test_assert($d !== $a, 'different IP gets a different id');

$issued = hp_agent_base_visitor_id('198.51.100.4', 'python-requests/2.32');
$token = hp_canary_token('llm', $issued);
hp_agent_test_assert(strpos($token, '-' . $issued . '-') !== false, 'canary token carries visitor id');
hp_agent_test_assert(hp_canary_parse($token)['visitor'] === $issued, 'canary parse returns visitor id');

hp_agent_bump_for_vid($issued, 'canary_reuse', 6);
$_SERVER['REMOTE_ADDR'] = '203.0.113.20';
$_SERVER['HTTP_USER_AGENT'] = 'curl/8.0';
hp_canary_reuse_check('Bearer ' . $token, 'llm:chat');
$state = hp_agent_state_load($issued);
hp_agent_test_assert(is_array($state), 'issued state exists');
hp_agent_test_assert(isset($state['reasons']['canary_reuse']), 'reuse applies to issued visitor');
hp_agent_test_assert(isset($state['reasons']['canary_fast']), 'fast reuse bonus applies to issued visitor');

hp_agent_test_remove($storage);
echo "OK\n";
