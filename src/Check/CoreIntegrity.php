<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Check;

/**
 * Files under vendor/magento that were modified after their package was installed.
 *
 * composer.lock's dist.shasum is the hash of the *archive*, not a per-file
 * manifest, so core files cannot be verified from the lock alone. A faithful
 * check means re-downloading every dist from repo.magento.com (credentialed,
 * hundreds of MB) and comparing file by file.
 *
 * ponytail: mtime heuristic instead — free, offline, no credentials, and it
 * catches every attacker who does not bother forging timestamps. Ceiling: touch(1)
 * defeats it. Upgrade path is dist re-download + per-file SHA-1 when someone
 * actually needs tamper-proof.
 */
final class CoreIntegrity
{
    /** Files this much newer than their package's median are suspect. */
    private const DRIFT_SECONDS = 172800;

    private const MAX_REPORTED = 20;

    private string $root;

    public function __construct(string $projectRoot)
    {
        $this->root = rtrim($projectRoot, '/');
    }

    public function run(): array
    {
        $vendor = $this->root . '/vendor/magento';
        if (!is_dir($vendor)) {
            return [[
                'severity' => 'info',
                'title'    => 'Core integrity skipped',
                'detail'   => 'vendor/magento not found — core is not composer-installed here.',
            ]];
        }

        $drifted = [];
        foreach (new \DirectoryIterator($vendor) as $entry) {
            if ($entry->isDot() || !$entry->isDir()) {
                continue;
            }
            foreach ($this->driftedIn($entry->getPathname()) as $file => $mtime) {
                $drifted[substr($file, strlen($this->root) + 1)] = $mtime;
            }
        }

        if ($drifted === []) {
            return [[
                'severity' => 'info',
                'title'    => 'No modification drift under vendor/magento',
                'detail'   => 'Heuristic only — mtimes can be forged.',
            ]];
        }

        arsort($drifted);
        $shown = array_slice($drifted, 0, self::MAX_REPORTED, true);
        $lines = [];
        foreach ($shown as $file => $mtime) {
            $lines[] = sprintf('%s  modified=%s', $file, date('Y-m-d H:i', $mtime));
        }
        if (count($drifted) > self::MAX_REPORTED) {
            $lines[] = sprintf('… and %d more', count($drifted) - self::MAX_REPORTED);
        }

        return [[
            'severity' => 'warning',
            'title'    => sprintf('%d core file(s) modified after install', count($drifted)),
            'detail'   => implode("\n", $lines),
        ]];
    }

    /** @return array<string,int> path => mtime */
    private function driftedIn(string $packageDir): array
    {
        $mtimes = [];
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($packageDir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::LEAVES_ONLY
        );

        foreach ($iterator as $file) {
            /** @var \SplFileInfo $file */
            if (strtolower($file->getExtension()) === 'php') {
                $mtimes[$file->getPathname()] = $file->getMTime();
            }
        }

        if (count($mtimes) < 5) {
            return [];
        }

        $sorted = array_values($mtimes);
        sort($sorted);
        $median = $sorted[intdiv(count($sorted), 2)];

        return array_filter($mtimes, static fn(int $m): bool => $m > $median + self::DRIFT_SECONDS);
    }
}
