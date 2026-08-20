<?php

declare(strict_types=1);

/**
 * Self-check for the filesystem and degradation paths.
 *   php test/checks-test.php
 */

require __DIR__ . '/../src/PatchAudit.php';
require __DIR__ . '/../src/ReleaseFeed.php';
require __DIR__ . '/../src/Check/MediaShells.php';
require __DIR__ . '/../src/Check/PatchStatus.php';

use Gtstudio\MagentoSecurityAudit\Check\MediaShells;
use Gtstudio\MagentoSecurityAudit\Check\PatchStatus;
use Gtstudio\MagentoSecurityAudit\ReleaseFeed;

$checks = 0;

function ok(bool $condition, string $label): void
{
    global $checks;
    $checks++;
    if (!$condition) {
        fwrite(STDERR, "FAIL: {$label}\n");
        exit(1);
    }
}

$GLOBALS['root'] = $root = sys_get_temp_dir() . '/msa-test-' . getmypid();
register_shutdown_function(static function () use ($root): void {
    exec('rm -rf ' . escapeshellarg($root));
});

mkdir($root . '/pub/media/catalog', 0777, true);
mkdir($root . '/pub/static/frontend', 0777, true);

// --- MediaShells: clean tree -------------------------------------------------
file_put_contents($root . '/pub/media/catalog/photo.jpg', 'x');
file_put_contents($root . '/pub/static/frontend/app.js', 'x');
ok((new MediaShells($root))->run() === [], 'clean media tree is silent');

// --- MediaShells: a dropped shell -------------------------------------------
file_put_contents($root . '/pub/media/catalog/thumb.php', '<?php system($_GET["c"]);');
$found = (new MediaShells($root))->run();
ok(count($found) === 1, 'shell under pub/media produces one finding');
ok($found[0]['severity'] === 'critical', 'media shell is critical');
ok(str_contains($found[0]['detail'], 'pub/media/catalog/thumb.php'), 'finding names the file');

// pub/static counts too, and .phtml is caught alongside .php
file_put_contents($root . '/pub/static/frontend/tpl.phtml', '<?php ?>');
ok(str_contains((new MediaShells($root))->run()[0]['detail'], 'pub/static/frontend/tpl.phtml'), 'pub/static .phtml caught');

// --- PatchStatus: an unreachable feed must NOT read as up to date ------------
// This is the invariant that matters most: silence and "current" are not the same.
file_put_contents($root . '/composer.lock', json_encode([
    'packages' => [['name' => 'magento/product-community-edition', 'version' => '2.4.7-p3']],
]));

$deadFeed = static fn(): ReleaseFeed => new ReleaseFeed(
    $GLOBALS['root'] . '/empty-cache',
    static fn(string $url): ?string => null
);

$offline = (new PatchStatus($root, '', false, $deadFeed()))->run();
ok(count($offline) === 1, 'offline yields exactly one finding');
ok($offline[0]['title'] === 'Patch status unknown', 'offline says unknown, not current');
ok($offline[0]['severity'] !== 'critical', 'unknown is not raised as critical');
ok(!str_contains(strtolower($offline[0]['title']), 'current'), 'unknown never claims current');

// --- PatchStatus: no composer.lock ------------------------------------------
$noLock = (new PatchStatus($root . '/nowhere', '', false, $deadFeed()))->run();
ok($noLock[0]['title'] === 'Patch status unknown', 'missing lock says unknown');

echo "checks: {$checks} checks passed\n";
