<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit;

/**
 * Fetches and caches Adobe's release list.
 *
 * Returns [] rather than throwing on any failure. Callers must treat [] as
 * "unknown", never as "up to date" — silence and a clean bill of health are not
 * the same signal.
 */
final class ReleaseFeed
{
    /** The feed moves roughly twice a month; re-fetching per composer run is waste. */
    private const TTL_SECONDS = 21600;

    private const TIMEOUT_SECONDS = 3;

    private string $cacheFile;

    /** @var callable(string):?string */
    private $fetcher;

    /**
     * @param callable(string):?string|null $fetcher Receives the URL, returns the body
     *        or null. Injected by the Composer plugin so its own downloader is used,
     *        and by the tests to simulate a dead network.
     */
    public function __construct(string $cacheDir, ?callable $fetcher = null)
    {
        $this->cacheFile = rtrim($cacheDir, '/') . '/gtstudio-magento-releases.json';
        $this->fetcher   = $fetcher ?? fn(string $url): ?string => $this->fetch($url);
    }

    public function get(): array
    {
        $cached = $this->readCache();
        if ($cached !== null) {
            return $cached;
        }

        $body = ($this->fetcher)(PatchAudit::FEED);

        if (is_string($body) && $body !== '') {
            $decoded = json_decode($body, true);
            if (is_array($decoded) && $decoded !== []) {
                $this->writeCache($body);
                return $decoded;
            }
        }

        // Network failed: a stale list still beats no answer.
        return $this->readCache(true) ?? [];
    }

    private function fetch(string $url): ?string
    {
        $context = stream_context_create([
            'http' => [
                'timeout'    => self::TIMEOUT_SECONDS,
                'user_agent' => 'gtstudio/magento-security-audit',
            ],
        ]);
        $body = @file_get_contents($url, false, $context);
        return $body === false ? null : $body;
    }

    private function readCache(bool $ignoreTtl = false): ?array
    {
        if (!is_file($this->cacheFile)) {
            return null;
        }
        if (!$ignoreTtl && (time() - (int) filemtime($this->cacheFile)) > self::TTL_SECONDS) {
            return null;
        }
        $decoded = json_decode((string) @file_get_contents($this->cacheFile), true);
        return is_array($decoded) && $decoded !== [] ? $decoded : null;
    }

    private function writeCache(string $body): void
    {
        $dir = dirname($this->cacheFile);
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        @file_put_contents($this->cacheFile, $body);
    }
}
