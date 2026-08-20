<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Ecomscan;

use Symfony\Component\Process\Process;

/**
 * Runs eComscan and folds its findings into our shape.
 *
 * Two deliberate flags:
 *   --format=json      the documented stable schema (check_results[], ctx)
 *   --skip-dashboard   the default uploads results to Sansec and retains them for
 *                      six months; on a client store that must be opt-in.
 *
 * Collapsing the output is most of the value here — raw eComscan JSON on a
 * compromised store is enormous and the caller needs twenty lines, not 200KB.
 */
final class Scanner
{
    private const TIMEOUT_SECONDS = 900;

    private const CRITICAL_CONFIDENCE = 70;

    private const MAX_REPORTED = 30;

    private string $binary;
    private string $root;

    public function __construct(string $binary, string $projectRoot)
    {
        $this->binary = $binary;
        $this->root   = rtrim($projectRoot, '/');
    }

    public function run(): array
    {
        $process = new Process(
            [$this->binary, '--format=json', '--skip-dashboard', $this->root],
            $this->root,
            null,
            null,
            self::TIMEOUT_SECONDS
        );
        $process->run();

        $decoded = json_decode($process->getOutput(), true);
        if (!is_array($decoded)) {
            return [[
                'severity' => 'info',
                'title'    => 'eComscan produced no parseable output',
                'detail'   => trim($process->getErrorOutput()) ?: 'Exit code ' . $process->getExitCode(),
            ]];
        }

        $results = $decoded['check_results'] ?? [];
        if (!is_array($results) || $results === []) {
            return [[
                'severity' => 'info',
                'title'    => 'eComscan found nothing',
                'detail'   => 'Signature scan completed with no detections.',
            ]];
        }

        $findings = [];
        foreach ($results as $hit) {
            if (!is_array($hit)) {
                continue;
            }
            $confidence = (int) ($hit['confidence'] ?? 0);
            $findings[] = [
                'severity' => $confidence >= self::CRITICAL_CONFIDENCE ? 'critical' : 'warning',
                'title'    => sprintf(
                    '[eComscan/%s %d%%] %s',
                    $hit['class'] ?? 'unknown',
                    $confidence,
                    $hit['name'] ?? 'unnamed detection'
                ),
                'detail'   => trim(sprintf(
                    "%s\n%s\n%s",
                    (string) ($hit['source'] ?? ''),
                    $this->snippet((string) ($hit['snippet'] ?? '')),
                    (string) ($hit['moreinfo'] ?? '')
                )),
            ];
            if (count($findings) >= self::MAX_REPORTED) {
                $findings[] = [
                    'severity' => 'info',
                    'title'    => sprintf('eComscan output truncated at %d detections', self::MAX_REPORTED),
                    'detail'   => sprintf('Run "%s --format=json %s" directly for the full report.', $this->binary, $this->root),
                ];
                break;
            }
        }

        return $findings;
    }

    private function snippet(string $value): string
    {
        $flat = preg_replace('/\s+/', ' ', trim($value)) ?? $value;
        return mb_strlen($flat) <= 160 ? $flat : mb_substr($flat, 0, 159) . '…';
    }
}
