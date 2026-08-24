<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Check;

/**
 * Execution primitives in PHP that Magento wrote, not a developer.
 *
 * generated/ and var/view_preprocessed/ hold machine-generated code: interceptors,
 * proxies, factories, compiled templates. None of it has any business calling
 * eval, base64_decode or shell_exec, and all of it is writable by the web user and
 * read by nobody. That combination is why backdoors persist there long after the
 * obvious ones under pub/media are cleaned up.
 *
 * pub/ is walked too, minus media/ and static/ — MediaShells already reports any
 * PHP under those, and in developer mode pub/static is a symlink farm pointing
 * back into vendor/.
 */
final class InjectedPayloads
{
    private const DIRECTORIES = ['generated', 'var', 'pub'];

    /**
     * Huge, symlinked, or full of legitimately eval-ish code.
     *
     * var/view_preprocessed is the notable exclusion: it holds compiled .phtml,
     * and two of Magento's own admin templates (sales-rule promo, config system
     * js) call JavaScript eval(), so scanning it reports a critical finding on
     * every healthy store that has opened those admin pages.
     */
    private const PRUNE = [
        'var/cache',
        'var/view_preprocessed',
        'var/page_cache',
        'var/composer_home',
        'var/log',
        'var/report',
        'var/session',
        'var/tmp',
        'pub/media',
        'pub/static',
    ];

    private const EXTENSIONS = ['php', 'phtml', 'phar'];

    /**
     * A backdoor calls these as global functions, so declarations and member
     * calls must not match. vendor/magento declares function exec(), assert()
     * and passthru(), and every proxy and interceptor generated for those
     * classes repeats the signature verbatim — matching those would report a
     * critical finding on a stock compiled store.
     *
     * The first branch swallows any function declaration; the lookbehind rejects
     * ->exec(, ::exec( and my_exec(. Only branches 1 and 2 are real hits.
     *
     * No bare-base64 heuristic: a blob with nothing to decode it is inert.
     */
    private const PATTERN = '/function\s+\w+\s*\(|(?<![\w>:$])(eval|assert|base64_decode|gzinflate|gzuncompress|str_rot13|create_function|shell_exec|passthru|proc_open|popen|system|exec)\s*\(|(php:\/\/input)/i';

    /** A store with more generated files than this has bigger problems than this scan. */
    private const MAX_FILES = 50000;

    private const MAX_REPORTED = 20;

    private string $root;

    public function __construct(string $projectRoot)
    {
        $this->root = rtrim($projectRoot, '/');
    }

    public function run(): array
    {
        $prune   = array_map(fn(string $p): string => $this->root . '/' . $p, self::PRUNE);
        $hits    = [];
        $scanned = 0;

        foreach (self::DIRECTORIES as $relative) {
            $dir = $this->root . '/' . $relative;
            if (!is_dir($dir)) {
                continue;
            }
            foreach ($this->walk($dir, $prune) as $path) {
                if (++$scanned > self::MAX_FILES) {
                    break 2;
                }
                $content = @file_get_contents($path);
                if ($content === false || $content === '') {
                    continue;
                }
                $payload = $this->payload($content);
                if ($payload !== null) {
                    $hits[substr($path, strlen($this->root) + 1)] = $payload;
                }
            }
        }

        $findings = [];

        if ($hits !== []) {
            ksort($hits);
            $lines = [];
            foreach (array_slice($hits, 0, self::MAX_REPORTED, true) as $file => $matched) {
                $lines[] = sprintf('%s  matched=%s', $file, $matched);
            }
            if (count($hits) > self::MAX_REPORTED) {
                $lines[] = sprintf('… and %d more', count($hits) - self::MAX_REPORTED);
            }
            $findings[] = [
                'severity' => 'critical',
                'title'    => sprintf('%d generated PHP file(s) contain execution primitives', count($hits)),
                'detail'   => implode("\n", $lines),
            ];
        }

        if ($scanned > self::MAX_FILES) {
            $findings[] = [
                'severity' => 'info',
                'title'    => sprintf('Payload scan stopped at %d files', self::MAX_FILES),
                'detail'   => 'generated/ and var/ are larger than expected; the scan is incomplete.',
            ];
        }

        return $findings;
    }

    /** The matched primitive, or null when the file only declares or calls methods. */
    private function payload(string $content): ?string
    {
        if (!preg_match_all(self::PATTERN, $content, $matches, PREG_SET_ORDER)) {
            return null;
        }
        foreach ($matches as $set) {
            if (($set[1] ?? '') !== '') {
                return strtolower($set[1]) . '(';
            }
            if (($set[2] ?? '') !== '') {
                return strtolower($set[2]);
            }
        }
        return null;
    }

    /** @return \Generator<string> */
    private function walk(string $dir, array $prune): \Generator
    {
        $filtered = new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            static function (\SplFileInfo $file) use ($prune): bool {
                // Never follow a symlink: developer mode fills the webroot with
                // links back into vendor/, which is not what this check is about.
                if ($file->isLink()) {
                    return false;
                }
                return !$file->isDir() || !in_array($file->getPathname(), $prune, true);
            }
        );

        foreach (new \RecursiveIteratorIterator($filtered, \RecursiveIteratorIterator::LEAVES_ONLY) as $file) {
            /** @var \SplFileInfo $file */
            if (in_array(strtolower($file->getExtension()), self::EXTENSIONS, true)) {
                yield $file->getPathname();
            }
        }
    }
}
