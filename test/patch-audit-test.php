<?php

declare(strict_types=1);

/**
 * Self-check for PatchAudit. No framework, no network.
 *   php test/patch-audit-test.php
 */

require __DIR__ . '/../src/PatchAudit.php';

use Gtstudio\MagentoSecurityAudit\PatchAudit;

$checks = 0;

/** assert() is a no-op under zend.assertions=-1, so don't depend on it. */
function ok(bool $condition, string $label): void
{
    global $checks;
    $checks++;
    if (!$condition) {
        fwrite(STDERR, "FAIL: {$label}\n");
        exit(1);
    }
}

/** Feed shaped like magento_releases.json — only the keys matter. */
$releases = array_fill_keys(
    ['2.4.9', '2.4.9-beta1', '2.4.8-p5', '2.4.8', '2.4.7-p10', '2.4.7-p9', '2.4.7', '2.4.6-p8'],
    []
);

$lock = static fn(string $version): array => [
    'packages' => [
        ['name' => 'magento/module-catalog', 'version' => '104.0.0'],
        ['name' => 'magento/product-community-edition', 'version' => $version],
    ],
];

// --- branch() -------------------------------------------------------------
ok(PatchAudit::branch('2.4.7-p10') === '2.4.7', 'PatchAudit::branch(\'2.4.7-p10\') === \'2.4.7\'');
ok(PatchAudit::branch('2.4.7') === '2.4.7', 'PatchAudit::branch(\'2.4.7\') === \'2.4.7\'');
ok(PatchAudit::branch('2.4.9-beta1') === '2.4.9', 'PatchAudit::branch(\'2.4.9-beta1\') === \'2.4.9\'');

// --- latestInBranch() -----------------------------------------------------
$known = array_keys($releases);
// -p10 must beat -p9: proves version_compare reads "p" as a patch-level marker.
ok(PatchAudit::latestInBranch('2.4.7-p3', $known) === '2.4.7-p10', 'PatchAudit::latestInBranch(\'2.4.7-p3\', $known) === \'2.4.7-p10\'');
ok(PatchAudit::latestInBranch('2.4.8', $known) === '2.4.8-p5', 'PatchAudit::latestInBranch(\'2.4.8\', $known) === \'2.4.8-p5\'');
// Prereleases never win.
ok(PatchAudit::latestInBranch('2.4.9', $known) === '2.4.9', 'PatchAudit::latestInBranch(\'2.4.9\', $known) === \'2.4.9\'');
// Unknown branch yields nothing rather than a wrong branch's answer.
ok(PatchAudit::latestInBranch('2.4.5-p1', $known) === null, 'PatchAudit::latestInBranch(\'2.4.5-p1\', $known) === null');

// --- newestBranch() -------------------------------------------------------
ok(PatchAudit::newestBranch($known) === '2.4.9', 'PatchAudit::newestBranch($known) === \'2.4.9\'');

// --- installedVersion() ---------------------------------------------------
ok(PatchAudit::installedVersion($lock('2.4.7-p3')) === ['magento/product-community-edition', '2.4.7-p3'], 'PatchAudit::installedVersion($lock(\'2.4.7-p3\')) === [\'magento/product-community-edition\', \'2.4.7-p3\']');
ok(PatchAudit::installedVersion(['packages' => []]) === null, 'PatchAudit::installedVersion([\'packages\' => []]) === null');
// Enterprise is found too, and a leading "v" is stripped. (Was an assert(), which
// is a no-op under zend.assertions=-1 — so Adobe Commerce went effectively untested.)
ok(PatchAudit::installedVersion([
    'packages-dev' => [['name' => 'magento/product-enterprise-edition', 'version' => 'v2.4.8']],
]) === ['magento/product-enterprise-edition', '2.4.8'], 'Adobe Commerce (enterprise) edition is detected');

// --- Adobe Commerce shares CE's numbering and feed keys ---------------------
// magento_releases.json keys on the shared version and lists magento2-base and
// magento2-ee-base under the same key, so one feed serves both editions.
$eeLock = static fn(string $version): array => [
    'packages' => [['name' => 'magento/product-enterprise-edition', 'version' => $version]],
];
$eeBehind = PatchAudit::check($eeLock('2.4.7-p3'), $releases);
ok(count($eeBehind) === 2, 'enterprise drift is detected exactly like community');
ok(str_contains($eeBehind[0], 'magento/product-enterprise-edition'), 'enterprise warning names the enterprise package');
ok(str_contains($eeBehind[0], '2.4.7-p10'), 'enterprise warning names the current patch release');
ok(PatchAudit::check($eeLock('2.4.9'), $releases) === [], 'current enterprise store is silent');

// --- check() --------------------------------------------------------------
// Behind on its branch AND on an older branch: two lines.
$behind = PatchAudit::check($lock('2.4.7-p3'), $releases);
ok(count($behind) === 2, 'count($behind) === 2');
ok(str_contains($behind[0], '2.4.7-p3 is behind'), 'str_contains($behind[0], \'2.4.7-p3 is behind\')');
ok(str_contains($behind[0], '2.4.7-p10'), 'str_contains($behind[0], \'2.4.7-p10\')');
ok(str_contains($behind[1], '2.4.9'), 'str_contains($behind[1], \'2.4.9\')');

// Current on an older branch: only the newer-branch note.
$oldBranchCurrent = PatchAudit::check($lock('2.4.7-p10'), $releases);
ok(count($oldBranchCurrent) === 1, 'count($oldBranchCurrent) === 1');
ok(str_contains($oldBranchCurrent[0], 'newer branch'), 'str_contains($oldBranchCurrent[0], \'newer branch\')');

// Fully current: complete silence. This is the one that must never regress.
ok(PatchAudit::check($lock('2.4.9'), $releases) === [], 'PatchAudit::check($lock(\'2.4.9\'), $releases) === []');

// Unusable inputs yield silence, never a false "up to date".
ok(PatchAudit::check($lock('2.4.7-p3'), []) === [], 'PatchAudit::check($lock(\'2.4.7-p3\'), []) === []');
ok(PatchAudit::check(['packages' => []], $releases) === [], 'PatchAudit::check([\'packages\' => []], $releases) === []');

echo "patch-audit: {$checks} checks passed\n";
