<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Ecomscan;

/**
 * Locates Sansec's eComscan binary, if the operator installed it.
 *
 * eComscan is a paid, closed-source product. Nothing of it is bundled here; this
 * only shells out to a binary the operator chose to install.
 */
final class Detector
{
    private const PROBE_PATHS = [
        'vendor/bin/ecomscan',
        'bin/ecomscan',
    ];

    private const ABSOLUTE_PATHS = [
        '/usr/local/bin/ecomscan',
        '/usr/bin/ecomscan',
    ];

    private string $root;

    public function __construct(string $projectRoot)
    {
        $this->root = rtrim($projectRoot, '/');
    }

    public function detect(): ?string
    {
        foreach (self::PROBE_PATHS as $relative) {
            $path = $this->root . '/' . $relative;
            if (is_executable($path)) {
                return $path;
            }
        }

        $home = getenv('HOME');
        if ($home) {
            $candidate = rtrim($home, '/') . '/bin/ecomscan';
            if (is_executable($candidate)) {
                return $candidate;
            }
        }

        foreach (self::ABSOLUTE_PATHS as $path) {
            if (is_executable($path)) {
                return $path;
            }
        }

        $which = trim((string) @shell_exec('command -v ecomscan 2>/dev/null'));
        return $which !== '' ? $which : null;
    }

    public function installHint(): string
    {
        return 'Signature coverage is OFF. Install eComscan (paid, Sansec): curl https://ecomscan.com | sh';
    }
}
