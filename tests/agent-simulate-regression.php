<?php
declare(strict_types=1);

$root = (string) getenv('FREEBSDMY_ROOT');
if ($root === '' || !is_dir($root)) {
    fwrite(STDERR, "FREEBSDMY_ROOT must point to a local freebsd.my checkout\n");
    exit(1);
}
$script = $root . '/wp-admin/bin/agent-simulate.php';
if (!is_file($script)) {
    fwrite(STDERR, "FAIL: simulator script missing\n");
    exit(1);
}
$php = PHP_BINARY;
$cases = [
    'agent' => 'candidate',
    'human' => 'normal',
    'scanner' => 'normal',
];
foreach ($cases as $persona => $expectedClass) {
    $output = [];
    $code = 1;
    exec(escapeshellarg($php) . ' ' . escapeshellarg($script) . ' --as=' . $persona . ' --json', $output, $code);
    $line = trim(implode("\n", $output));
    $data = json_decode($line, true);
    if (!is_array($data)) {
        fwrite(STDERR, "FAIL: $persona did not print JSON: $line\n");
        exit(1);
    }
    if ($code !== 0 || empty($data['pass'])) {
        fwrite(STDERR, "FAIL: $persona scenario did not pass (code $code)\n");
        exit(1);
    }
    if (($data['class'] ?? '') !== $expectedClass) {
        fwrite(STDERR, "FAIL: $persona class " . (string) ($data['class'] ?? '') . " expected $expectedClass\n");
        exit(1);
    }
    if ($persona === 'scanner' && empty($data['skipped'])) {
        fwrite(STDERR, "FAIL: scanner should be skipped\n");
        exit(1);
    }
}
echo "OK\n";
