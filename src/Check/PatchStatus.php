<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Check;

use Gtstudio\MagentoSecurityAudit\PatchAudit;
use Gtstudio\MagentoSecurityAudit\ReleaseFeed;

/**
 * Adobe security-release drift, plus the specific CVEs behind it.
 *
 * Worth stating plainly because it is the reason this package exists:
 * `composer audit` does NOT cover Magento core. The advisory DB it reads holds
 * 133 entries for magento/product-community-edition and they are nearly all
 * CVE-2019 — Adobe does not publish APSB bulletins into the Composer ecosystem
 * databases. Only the release list below reflects reality.
 */
final class PatchStatus
{
    private const NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe:2.3:a:adobe:commerce:%s:*:*:*:*:*:*:*';

    private const NVD_TIMEOUT = 5;

    private const MAX_CVES = 15;

    private string $root;
    private bool $withCves;
    private ReleaseFeed $feed;

    public function __construct(
        string $projectRoot,
        string $cacheDir,
        bool $withCves = true,
        ?ReleaseFeed $feed = null
    ) {
        $this->root     = rtrim($projectRoot, '/');
        $this->withCves = $withCves;
        // Injectable so the "unknown must never read as current" invariant is testable.
        $this->feed     = $feed ?? new ReleaseFeed($cacheDir);
    }

    public function run(): array
    {
        $lock = $this->readLock();
        if ($lock === []) {
            return [[
                'severity' => 'info',
                'title'    => 'Patch status unknown',
                'detail'   => 'composer.lock not found or unreadable.',
            ]];
        }

        $releases = $this->feed->get();
        if ($releases === []) {
            // Never let a failed fetch read as a clean bill of health.
            return [[
                'severity' => 'info',
                'title'    => 'Patch status unknown',
                'detail'   => 'Could not reach the Adobe release list and no cached copy is available.',
            ]];
        }

        $installed = PatchAudit::installedVersion($lock);
        $warnings  = PatchAudit::check($lock, $releases);

        if ($warnings === []) {
            return [[
                'severity' => 'info',
                'title'    => sprintf('Magento %s is current', $installed[1] ?? 'unknown'),
                'detail'   => 'No newer security release for this branch.',
            ]];
        }

        $findings = [[
            'severity' => 'critical',
            'title'    => 'Behind on Adobe security releases',
            'detail'   => implode("\n", $warnings),
        ]];

        if ($this->withCves && $installed !== null) {
            $cves = $this->cves(PatchAudit::branch($installed[1]));
            if ($cves !== []) {
                $findings[] = [
                    'severity' => 'warning',
                    'title'    => sprintf('%d known CVE(s) matching this version in NVD', count($cves)),
                    'detail'   => implode("\n", $cves),
                ];
            }
        }

        return $findings;
    }

    /**
     * NVD allows 5 requests / 30s anonymously, which is why this is CLI-only and
     * never runs from the composer hook.
     *
     * @return string[]
     */
    private function cves(string $branch): array
    {
        $context = stream_context_create([
            'http' => ['timeout' => self::NVD_TIMEOUT, 'user_agent' => 'gtstudio/magento-security-audit'],
        ]);

        $body = @file_get_contents(sprintf(self::NVD, $branch), false, $context);
        if ($body === false) {
            return [];
        }

        $data = json_decode($body, true);
        if (!is_array($data) || empty($data['vulnerabilities'])) {
            return [];
        }

        $rows = [];
        foreach ($data['vulnerabilities'] as $entry) {
            $cve      = $entry['cve'] ?? [];
            $severity = $cve['metrics']['cvssMetricV31'][0]['cvssData']['baseSeverity'] ?? '?';
            $rows[]   = sprintf(
                '%-18s %-8s %s',
                $cve['id'] ?? '?',
                $severity,
                mb_substr((string) ($cve['descriptions'][0]['value'] ?? ''), 0, 90)
            );
            if (count($rows) >= self::MAX_CVES) {
                $rows[] = sprintf('… truncated at %d; see NVD for the full list.', self::MAX_CVES);
                break;
            }
        }
        return $rows;
    }

    private function readLock(): array
    {
        $file = $this->root . '/composer.lock';
        if (!is_file($file)) {
            return [];
        }
        $decoded = json_decode((string) file_get_contents($file), true);
        return is_array($decoded) ? $decoded : [];
    }
}
