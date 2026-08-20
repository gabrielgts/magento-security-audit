<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Check;

/**
 * Executable files under pub/media and pub/static.
 *
 * These should never exist. Magento ships pub/media/.htaccess to deny them, but
 * nginx ignores .htaccess entirely — which is most production stacks — so an
 * uploaded shell here is directly reachable. Any hit is critical.
 */
final class MediaShells
{
    private const EXTENSIONS = ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar', 'phps'];

    private const DIRECTORIES = ['pub/media', 'pub/static'];

    /** Enough to prove compromise; the full list belongs in a real IR tool. */
    private const MAX_REPORTED = 25;

    private string $root;

    public function __construct(string $projectRoot)
    {
        $this->root = rtrim($projectRoot, '/');
    }

    public function run(): array
    {
        $hits = [];

        foreach (self::DIRECTORIES as $relative) {
            $dir = $this->root . '/' . $relative;
            if (!is_dir($dir)) {
                continue;
            }
            foreach ($this->walk($dir) as $path) {
                $hits[] = $relative . substr($path, strlen($dir));
                if (count($hits) > self::MAX_REPORTED) {
                    break 2;
                }
            }
        }

        if ($hits === []) {
            return [];
        }

        $shown     = array_slice($hits, 0, self::MAX_REPORTED);
        $truncated = count($hits) > self::MAX_REPORTED ? ' (and more)' : '';

        return [[
            'severity' => 'critical',
            'title'    => sprintf('%d executable file(s) under pub/media or pub/static', count($shown)),
            'detail'   => implode("\n", $shown) . $truncated,
        ]];
    }

    /** @return \Generator<string> */
    private function walk(string $dir): \Generator
    {
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::LEAVES_ONLY
        );

        foreach ($iterator as $file) {
            /** @var \SplFileInfo $file */
            if (in_array(strtolower($file->getExtension()), self::EXTENSIONS, true)) {
                yield $file->getPathname();
            }
        }
    }
}
