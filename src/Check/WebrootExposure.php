<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Check;

/**
 * Files sitting in the webroot that should never be fetchable: VCS metadata,
 * database dumps and backup archives, and PHP entrypoints Magento does not ship.
 *
 * Severity follows reachability, not badness. Magento's recommended docroot is
 * pub/, so anything found there is directly fetchable and reported critical. The
 * same file at the project root is only reachable on a root-docroot setup, so it
 * is a warning that says which setup makes it critical — there is no reliable way
 * to read the docroot off the filesystem, and guessing it wrong either cries wolf
 * on every properly configured store or stays quiet on a leaking one.
 *
 * ponytail: depth 1 only. Leaks are dropped where they can be fetched by name,
 * which is the top of a docroot. A shell at pub/errors/x.php is missed; walk
 * deeper when someone turns up with one.
 */
final class WebrootExposure
{
    /** The only PHP files Magento 2.4 ships at the top of pub/ (or of a root docroot). */
    private const ENTRYPOINTS = ['index.php', 'get.php', 'static.php', 'cron.php', 'health_check.php'];

    private const EXECUTABLE = ['php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'phps'];

    /**
     * Tooling configs that live at a project root by convention — Magento itself
     * ships .php-cs-fixer.dist.php. Allowed at the root only; any of these turning
     * up inside pub/ is still worth a look.
     */
    private const TOOLING = [
        '.php-cs-fixer.php',
        '.php-cs-fixer.dist.php',
        '.phpstorm.meta.php',
        'rector.php',
        'ecs.php',
        'psalm.php',
        'phpstan.php',
    ];

    /** .git can be a directory or, in a worktree or submodule, a pointer file. */
    private const VCS = ['.git', '.svn', '.hg', '.bzr'];

    private const BACKUP = '/\.(sql|dump|bak|old|orig|save|swp|tar|tgz|zip|rar|7z|gz|bz2)$/i';

    private const MAX_REPORTED = 25;

    private string $root;

    public function __construct(string $projectRoot)
    {
        $this->root = rtrim($projectRoot, '/');
    }

    public function run(): array
    {
        return array_merge(
            $this->scan('pub', 'critical'),
            $this->scan('.', 'warning')
        );
    }

    private function scan(string $relative, string $severity): array
    {
        $dir = $relative === '.' ? $this->root : $this->root . '/' . $relative;
        if (!is_dir($dir)) {
            return [];
        }

        $vcs = $backups = $entrypoints = [];

        foreach (new \DirectoryIterator($dir) as $entry) {
            if ($entry->isDot()) {
                continue;
            }
            $name = $entry->getFilename();

            if (in_array($name, self::VCS, true)) {
                $vcs[] = $name;
                continue;
            }
            if ($entry->isDir()) {
                continue;
            }
            if (preg_match(self::BACKUP, $name)) {
                $backups[] = $name;
                continue;
            }
            $allowed = self::ENTRYPOINTS;
            if ($relative === '.') {
                $allowed = array_merge($allowed, self::TOOLING);
            }
            if (in_array(strtolower($entry->getExtension()), self::EXECUTABLE, true)
                && !in_array(strtolower($name), $allowed, true)
            ) {
                $entrypoints[] = $name;
            }
        }

        $where = $relative === '.' ? 'the project root' : $relative . '/';
        $note  = $severity === 'warning'
            ? "\nReachable only if the docroot is the project root rather than pub/."
            : '';

        return array_values(array_filter([
            $this->finding($severity, sprintf('Version control metadata in %s', $where), $relative, $vcs, $note),
            $this->finding($severity, sprintf('Database dump or backup archive in %s', $where), $relative, $backups, $note),
            $this->finding($severity, sprintf('Unrecognised PHP entrypoint in %s', $where), $relative, $entrypoints, $note),
        ]));
    }

    private function finding(string $severity, string $title, string $relative, array $names, string $note): ?array
    {
        if ($names === []) {
            return null;
        }

        sort($names);
        $prefix = $relative === '.' ? '' : $relative . '/';
        $shown  = array_slice($names, 0, self::MAX_REPORTED);
        $lines  = array_map(static fn(string $n): string => $prefix . $n, $shown);

        if (count($names) > self::MAX_REPORTED) {
            $lines[] = sprintf('… and %d more', count($names) - self::MAX_REPORTED);
        }

        return [
            'severity' => $severity,
            'title'    => sprintf('%s (%d)', $title, count($names)),
            'detail'   => implode("\n", $lines) . $note,
        ];
    }
}
