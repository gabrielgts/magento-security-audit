<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit;

/**
 * Patch-drift check against Adobe's release list.
 *
 * Deliberately free of Composer and Magento classes: the Composer plugin, the
 * bin/magento command and the standalone test all share this one implementation.
 */
final class PatchAudit
{
    public const FEED = 'https://raw.githubusercontent.com/magento/quality-patches/master/magento_releases.json';

    private const PACKAGES = [
        'magento/product-community-edition',
        'magento/product-enterprise-edition',
    ];

    /**
     * @param array $lock     Decoded composer.lock
     * @param array $releases Decoded magento_releases.json (version strings are the keys)
     * @return string[] Warning lines. Empty when current, or when either input is unusable.
     */
    public static function check(array $lock, array $releases): array
    {
        $installed = self::installedVersion($lock);
        if ($installed === null || $releases === []) {
            return [];
        }

        [$package, $version] = $installed;
        $known = array_keys($releases);
        $lines = [];

        $latest = self::latestInBranch($version, $known);
        if ($latest !== null && version_compare($version, $latest, '<')) {
            $lines[] = sprintf(
                '%s %s is behind — %s is the current security release for this branch.',
                $package,
                $version,
                $latest
            );
        }

        $newest = self::newestBranch($known);
        if ($newest !== null && version_compare(self::branch($version), $newest, '<')) {
            $lines[] = sprintf('A newer branch is available: %s (major upgrade, not a patch).', $newest);
        }

        return $lines;
    }

    /** @return array{0:string,1:string}|null [package, version] */
    public static function installedVersion(array $lock): ?array
    {
        $all = array_merge($lock['packages'] ?? [], $lock['packages-dev'] ?? []);
        foreach ($all as $pkg) {
            $name = $pkg['name'] ?? '';
            if (in_array($name, self::PACKAGES, true) && isset($pkg['version'])) {
                return [$name, ltrim((string) $pkg['version'], 'v')];
            }
        }
        return null;
    }

    /**
     * Newest -pN release sharing this version's X.Y.Z branch.
     *
     * version_compare already orders "2.4.7" < "2.4.7-p1" < "2.4.7-p10" correctly,
     * because PHP reads a bare "p" as its "pl" patch-level marker. No custom parser.
     */
    public static function latestInBranch(string $version, array $known): ?string
    {
        $branch = self::branch($version);
        $latest = null;

        foreach ($known as $candidate) {
            $candidate = (string) $candidate;
            if (self::branch($candidate) !== $branch || self::isPrerelease($candidate)) {
                continue;
            }
            if ($latest === null || version_compare($candidate, $latest, '>')) {
                $latest = $candidate;
            }
        }
        return $latest;
    }

    /** Highest stable X.Y.Z branch present in the feed. */
    public static function newestBranch(array $known): ?string
    {
        $newest = null;
        foreach ($known as $candidate) {
            $candidate = (string) $candidate;
            if (self::isPrerelease($candidate)) {
                continue;
            }
            $branch = self::branch($candidate);
            if ($newest === null || version_compare($branch, $newest, '>')) {
                $newest = $branch;
            }
        }
        return $newest;
    }

    /** "2.4.7-p10" -> "2.4.7" */
    public static function branch(string $version): string
    {
        return preg_replace('/-.*$/', '', $version) ?? $version;
    }

    private static function isPrerelease(string $version): bool
    {
        return (bool) preg_match('/-(beta|alpha|rc)/i', $version);
    }
}
