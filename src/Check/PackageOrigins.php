<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Check;

/**
 * Where composer.lock says each package was actually downloaded from.
 *
 * A lock entry pointing at a host nobody recognises is how a supply-chain swap
 * survives review: the package name stays magento/module-something, only the
 * dist URL changes. Reported as a warning rather than critical because a private
 * Satis or Repman mirror is normal in Magento shops — the point is that a human
 * confirms the host is theirs, not that the host is wrong.
 */
final class PackageOrigins
{
    /** Matched as an exact host or as a suffix, so codeload.github.com passes on github.com. */
    private const TRUSTED = [
        'magento.com',
        'packagist.org',
        'github.com',
        'githubusercontent.com',
        'gitlab.com',
        'bitbucket.org',
    ];

    private const MAX_REPORTED = 20;

    private string $root;

    public function __construct(string $projectRoot)
    {
        $this->root = rtrim($projectRoot, '/');
    }

    public function run(): array
    {
        $lock = json_decode((string) @file_get_contents($this->root . '/composer.lock'), true);
        if (!is_array($lock)) {
            return [];
        }

        $byHost = [];
        foreach (array_merge($lock['packages'] ?? [], $lock['packages-dev'] ?? []) as $package) {
            $url = (string) ($package['dist']['url'] ?? $package['source']['url'] ?? '');
            if ($url === '') {
                continue;
            }
            $host = strtolower((string) (parse_url($url, PHP_URL_HOST) ?? ''));
            if ($host === '') {
                // No host: a path or artifact repository, which is deliberate by definition.
                continue;
            }
            if (!$this->trusted($host)) {
                $byHost[$host][] = (string) ($package['name'] ?? '?');
            }
        }

        if ($byHost === []) {
            return [];
        }

        ksort($byHost);
        $lines = [];
        $total = 0;
        foreach ($byHost as $host => $names) {
            sort($names);
            $total += count($names);
            $shown  = array_slice($names, 0, self::MAX_REPORTED);
            $extra  = count($names) > self::MAX_REPORTED
                ? sprintf(' … and %d more', count($names) - self::MAX_REPORTED)
                : '';
            $lines[] = sprintf('%s  (%d)  %s%s', $host, count($names), implode(', ', $shown), $extra);
        }

        return [[
            'severity' => 'warning',
            'title'    => sprintf('%d package(s) sourced from %d unrecognised host(s)', $total, count($byHost)),
            'detail'   => implode("\n", $lines)
                . "\nConfirm each host is a mirror you control before trusting these packages.",
        ]];
    }

    private function trusted(string $host): bool
    {
        foreach (self::TRUSTED as $trusted) {
            if ($host === $trusted || str_ends_with($host, '.' . $trusted)) {
                return true;
            }
        }
        return false;
    }
}
