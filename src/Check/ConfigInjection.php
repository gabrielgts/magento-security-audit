<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Check;

use Magento\Framework\App\ResourceConnection;

/**
 * Script injection in core_config_data.
 *
 * The classic Magecart persistence spot: a skimmer dropped into a config value
 * that every page renders verbatim into <head> or the footer.
 */
final class ConfigInjection
{
    /** Config paths that are rendered into the page unescaped. */
    private const PATHS = [
        'design/head/includes',
        'design/head/scripts',
        'design/footer/absolute_footer',
        'design/footer/miscellaneous_html',
        'google/analytics/%',
        'dev/js/%',
    ];

    private const SUSPICIOUS = [
        '<script',
        'eval(',
        'atob(',
        'base64_decode',
        'document.write',
        'String.fromCharCode',
        'unescape(',
        'fromCharCode',
    ];

    /** Attacker-controlled and potentially huge — never echo a value whole. */
    private const SNIPPET_LENGTH = 160;

    private ResourceConnection $resource;

    public function __construct(ResourceConnection $resource)
    {
        $this->resource = $resource;
    }

    public function run(): array
    {
        $connection = $this->resource->getConnection();
        $table      = $this->resource->getTableName('core_config_data');

        $select = $connection->select()
            ->from($table, ['config_id', 'scope', 'scope_id', 'path', 'value']);

        $conditions = [];
        foreach (self::PATHS as $path) {
            $conditions[] = $connection->quoteInto('path LIKE ?', $path);
        }
        $select->where(implode(' OR ', $conditions));

        $findings = [];
        foreach ($connection->fetchAll($select) as $row) {
            $value = (string) ($row['value'] ?? '');
            if ($value === '') {
                continue;
            }

            $matched = $this->matches($value);
            if ($matched === null) {
                continue;
            }

            $findings[] = [
                'severity' => 'critical',
                'title'    => sprintf('Suspicious content in core_config_data: %s', $row['path']),
                'detail'   => sprintf(
                    "scope=%s/%s  matched=%s\n%s",
                    $row['scope'],
                    $row['scope_id'],
                    $matched,
                    $this->snippet($value)
                ),
            ];
        }

        return $findings;
    }

    private function matches(string $value): ?string
    {
        foreach (self::SUSPICIOUS as $needle) {
            if (stripos($value, $needle) !== false) {
                return $needle;
            }
        }
        // A long unbroken base64 run is the usual way a payload hides.
        if (preg_match('/[A-Za-z0-9+\/]{120,}={0,2}/', $value)) {
            return 'long base64 run';
        }
        return null;
    }

    private function snippet(string $value): string
    {
        $flat = preg_replace('/\s+/', ' ', trim($value)) ?? $value;
        return mb_strlen($flat) <= self::SNIPPET_LENGTH
            ? $flat
            : mb_substr($flat, 0, self::SNIPPET_LENGTH - 1) . '…';
    }
}
