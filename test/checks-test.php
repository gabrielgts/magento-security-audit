<?php

declare(strict_types=1);

/**
 * Self-check for the filesystem and degradation paths.
 *   php test/checks-test.php
 */

require __DIR__ . '/../src/PatchAudit.php';
require __DIR__ . '/../src/ReleaseFeed.php';
require __DIR__ . '/../src/Check/InjectedPayloads.php';
require __DIR__ . '/../src/Check/MediaShells.php';
require __DIR__ . '/../src/Check/PackageOrigins.php';
require __DIR__ . '/../src/Check/PatchStatus.php';
require __DIR__ . '/../src/Check/WebrootExposure.php';

use Gtstudio\MagentoSecurityAudit\Check\InjectedPayloads;
use Gtstudio\MagentoSecurityAudit\Check\MediaShells;
use Gtstudio\MagentoSecurityAudit\Check\PackageOrigins;
use Gtstudio\MagentoSecurityAudit\Check\PatchStatus;
use Gtstudio\MagentoSecurityAudit\Check\WebrootExposure;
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

// --- WebrootExposure ---------------------------------------------------------
// A stock webroot is silent: pub/index.php and friends are the shipped entrypoints.
foreach (['index.php', 'get.php', 'static.php', 'cron.php', 'health_check.php'] as $entrypoint) {
    file_put_contents($root . '/pub/' . $entrypoint, '<?php');
}
ok((new WebrootExposure($root))->run() === [], 'stock webroot is silent');

$byTitle = static function (array $findings, string $needle): ?array {
    foreach ($findings as $finding) {
        if (str_contains($finding['title'], $needle)) {
            return $finding;
        }
    }
    return null;
};

// Anything in pub/ is fetchable, so it is critical.
file_put_contents($root . '/pub/wp-login.php', '<?php');
file_put_contents($root . '/pub/db.sql.gz', 'x');
mkdir($root . '/pub/.git');
$exposed = (new WebrootExposure($root))->run();

ok($byTitle($exposed, 'Unrecognised PHP entrypoint in pub/') !== null, 'stray pub/ php is reported');
ok($byTitle($exposed, 'Unrecognised PHP entrypoint in pub/')['severity'] === 'critical', 'stray pub/ php is critical');
ok(str_contains($byTitle($exposed, 'Unrecognised PHP entrypoint in pub/')['detail'], 'pub/wp-login.php'), 'finding names the stray file');
ok(!str_contains($byTitle($exposed, 'Unrecognised PHP entrypoint in pub/')['detail'], 'index.php'), 'shipped entrypoints are not reported');
ok($byTitle($exposed, 'backup archive in pub/')['severity'] === 'critical', 'dump in pub/ is critical');
ok($byTitle($exposed, 'Version control metadata in pub/')['severity'] === 'critical', 'pub/.git is critical');

// The same files at the project root are only reachable on a root docroot.
file_put_contents($root . '/dump.sql', 'x');
mkdir($root . '/.git');
$atRoot = (new WebrootExposure($root))->run();
ok($byTitle($atRoot, 'backup archive in the project root')['severity'] === 'warning', 'dump at root is a warning, not critical');
ok(str_contains($byTitle($atRoot, 'Version control metadata in the project root')['detail'], 'docroot'), 'root finding explains when it matters');

// --- InjectedPayloads --------------------------------------------------------
mkdir($root . '/generated/code/Magento/Catalog', 0777, true);
file_put_contents(
    $root . '/generated/code/Magento/Catalog/Interceptor.php',
    '<?php class Interceptor { public function getSystemValue() { return $this->_getSystem(); } }'
);
ok((new InjectedPayloads($root))->run() === [], 'ordinary generated code is silent');
// getSystemValue() above proves the word boundary: "system(" must not match inside it.

file_put_contents(
    $root . '/generated/code/Magento/Catalog/Proxy.php',
    '<?php eval(base64_decode($_COOKIE["x"]));'
);
$payloads = (new InjectedPayloads($root))->run();
ok(count($payloads) === 1, 'payload in generated/ produces one finding');
ok($payloads[0]['severity'] === 'critical', 'generated payload is critical');
ok(str_contains($payloads[0]['detail'], 'generated/code/Magento/Catalog/Proxy.php'), 'payload finding names the file');

// pub/media and pub/static are MediaShells' job; scanning them here would double-report.
file_put_contents($root . '/pub/media/catalog/shell2.php', '<?php eval($_GET["c"]);');
ok(
    !str_contains((new InjectedPayloads($root))->run()[0]['detail'], 'shell2.php'),
    'pub/media is pruned, not double-reported'
);

// --- PackageOrigins ----------------------------------------------------------
$writeLock = static function (array $packages) use ($root): void {
    file_put_contents($root . '/composer.lock', json_encode(['packages' => $packages]));
};

$writeLock([
    ['name' => 'magento/product-community-edition', 'dist' => ['url' => 'https://repo.magento.com/archives/x.zip']],
    ['name' => 'symfony/console', 'dist' => ['url' => 'https://api.github.com/repos/symfony/console/zipball/abc']],
]);
ok((new PackageOrigins($root))->run() === [], 'known hosts are silent');

$writeLock([
    ['name' => 'magento/module-catalog', 'dist' => ['url' => 'https://cdn.evil.example/module-catalog.zip']],
    ['name' => 'vendor/local', 'dist' => ['type' => 'path', 'url' => '../local-module']],
]);
$origins = (new PackageOrigins($root))->run();
ok(count($origins) === 1, 'unknown host produces one finding');
ok($origins[0]['severity'] === 'warning', 'unknown host is a warning, not critical');
ok(str_contains($origins[0]['detail'], 'cdn.evil.example'), 'finding names the host');
ok(!str_contains($origins[0]['detail'], 'vendor/local'), 'path repositories are not flagged');

// --- Exceptions the real 2.4.8 tree turned up -------------------------------
// Magento ships .php-cs-fixer.dist.php at the project root; rector/ecs/psalm are
// the same convention. None of them is a dropped shell.
foreach (['.php-cs-fixer.dist.php', 'rector.php', '.phpstorm.meta.php'] as $tooling) {
    file_put_contents($root . '/' . $tooling, '<?php');
}
ok(
    $byTitle((new WebrootExposure($root))->run(), 'Unrecognised PHP entrypoint in the project root') === null,
    'tooling configs at the project root are not reported'
);
// ...but the same name inside pub/ still is: nothing puts rector.php in a docroot.
file_put_contents($root . '/pub/rector.php', '<?php');
ok(
    str_contains($byTitle((new WebrootExposure($root))->run(), 'Unrecognised PHP entrypoint in pub/')['detail'], 'pub/rector.php'),
    'tooling names are only exempt at the project root'
);
unlink($root . '/pub/rector.php');

// vendor/magento declares function exec(), assert() and passthru(); every proxy
// and interceptor generated for those classes repeats the signature.
file_put_contents(
    $root . '/generated/code/Magento/Catalog/Shell.php',
    '<?php class Shell { public function exec(array $c) { return $this->_getSubject()->exec($c); }'
        . ' public function assert($v) { return parent::assert($v); }'
        . ' public function passthru($c) { return self::passthru($c); } }'
);
$declared = (new InjectedPayloads($root))->run();
ok(
    !str_contains($declared[0]['detail'], 'Shell.php'),
    'declarations and ->/:: calls of exec, assert, passthru are not payloads'
);

// Two of Magento's own admin templates call JavaScript eval(); they compile into
// var/view_preprocessed, which must therefore stay out of the scan.
mkdir($root . '/var/view_preprocessed/html', 0777, true);
file_put_contents(
    $root . '/var/view_preprocessed/html/salesrulejs.php',
    '<?php ?><script>var couponCodesGrid = eval(grid);</script>'
);
ok(
    !str_contains((new InjectedPayloads($root))->run()[0]['detail'], 'view_preprocessed'),
    'compiled templates are pruned — Magento admin templates call JS eval()'
);
// A payload one directory over in var/ is still caught.
mkdir($root . '/var/tmp2', 0777, true);
file_put_contents($root . '/var/tmp2/x.php', '<?php @eval($_POST["z"]);');
ok(
    str_contains((new InjectedPayloads($root))->run()[0]['detail'], 'var/tmp2/x.php'),
    'pruning view_preprocessed does not blind the rest of var/'
);

// Developer mode fills pub/static with symlinks into vendor/, which is full of
// .phtml. Following them reports a stock store as compromised.
mkdir($root . '/fake-vendor/module-catalog/view/templates', 0777, true);
file_put_contents($root . '/fake-vendor/module-catalog/view/templates/list.phtml', '<?php ?>');
symlink($root . '/fake-vendor/module-catalog/view/templates', $root . '/pub/static/templates');
ok(
    !str_contains((new MediaShells($root))->run()[0]['detail'], 'list.phtml'),
    'MediaShells does not follow developer-mode symlinks out of pub/static'
);

echo "checks: {$checks} checks passed\n";
