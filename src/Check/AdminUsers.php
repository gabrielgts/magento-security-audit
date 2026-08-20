<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Check;

use Magento\Framework\App\ResourceConnection;

/**
 * Admin account inventory.
 *
 * Deliberately a report for a human to eyeball rather than a verdict — a new
 * admin account is only suspicious if nobody on the team created it.
 */
final class AdminUsers
{
    private const RECENT_DAYS = 30;

    private ResourceConnection $resource;

    public function __construct(ResourceConnection $resource)
    {
        $this->resource = $resource;
    }

    public function run(): array
    {
        $connection = $this->resource->getConnection();
        $table      = $this->resource->getTableName('admin_user');

        $select = $connection->select()
            ->from($table, ['username', 'email', 'created', 'logdate', 'is_active'])
            ->order('created DESC');

        $rows = $connection->fetchAll($select);
        if ($rows === []) {
            return [];
        }

        $cutoff   = time() - (self::RECENT_DAYS * 86400);
        $findings = [];
        $lines    = [];

        foreach ($rows as $row) {
            $created = strtotime((string) ($row['created'] ?? '')) ?: 0;
            $active  = (int) ($row['is_active'] ?? 0) === 1;
            $flags   = [];

            if ($created > $cutoff) {
                $flags[] = 'created in the last ' . self::RECENT_DAYS . ' days';
            }
            if ($active && empty($row['logdate'])) {
                $flags[] = 'active but never logged in';
            }

            $lines[] = sprintf(
                '%-24s %-32s created=%s last_login=%s%s',
                $row['username'],
                $row['email'],
                $row['created'] ?: '?',
                $row['logdate'] ?: 'never',
                $flags ? '  <-- ' . implode('; ', $flags) : ''
            );

            if ($flags) {
                $findings[] = [
                    'severity' => 'warning',
                    'title'    => sprintf('Admin account "%s": %s', $row['username'], implode('; ', $flags)),
                    'detail'   => sprintf('email=%s  created=%s', $row['email'], $row['created'] ?: '?'),
                ];
            }
        }

        $findings[] = [
            'severity' => 'info',
            'title'    => sprintf('%d admin account(s)', count($rows)),
            'detail'   => implode("\n", $lines),
        ];

        return $findings;
    }
}
