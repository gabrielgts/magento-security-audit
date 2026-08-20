<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit;

use Composer\Composer;
use Composer\EventDispatcher\EventSubscriberInterface;
use Composer\Factory;
use Composer\IO\IOInterface;
use Composer\Plugin\PluginInterface;
use Composer\Script\ScriptEvents;
use Composer\Util\HttpDownloader;

/**
 * Warns, after a dependency change, when the store is behind on Adobe security releases.
 *
 * Subscribes to POST_UPDATE_CMD only. Installer.php picks the event off its update
 * flag, so this fires for `update`, `require` and `remove` — but NOT for a plain
 * `composer install` against a committed lock, which is the deploy path and must
 * stay silent and offline.
 */
final class Plugin implements PluginInterface, EventSubscriberInterface
{
    private Composer $composer;
    private IOInterface $io;

    public static function getSubscribedEvents(): array
    {
        return [ScriptEvents::POST_UPDATE_CMD => 'onPostUpdate'];
    }

    public function activate(Composer $composer, IOInterface $io): void
    {
        // Plugins are activated on every composer command. Keep this trivial.
        $this->composer = $composer;
        $this->io       = $io;
    }

    public function deactivate(Composer $composer, IOInterface $io): void
    {
    }

    public function uninstall(Composer $composer, IOInterface $io): void
    {
    }

    public function onPostUpdate(): void
    {
        // A security notice must never be the reason someone's build fails.
        try {
            foreach ($this->warnings() as $line) {
                $this->io->writeError('<warning>magento-security-audit:</warning> ' . $line);
            }
        } catch (\Throwable) {
            // Intentionally silent.
        }
    }

    /** @return string[] */
    private function warnings(): array
    {
        if (getenv('MAGENTO_BOOST_SKIP_AUDIT')) {
            return [];
        }

        $lock = $this->readLock();
        if ($lock === []) {
            return [];
        }

        $cacheDir = (string) $this->composer->getConfig()->get('cache-dir');
        $feed     = new ReleaseFeed($cacheDir, fn(string $url): ?string => $this->download($url));
        $releases = $feed->get();

        return PatchAudit::check($lock, $releases);
    }

    private function readLock(): array
    {
        $lockFile = Factory::getLockFile(Factory::getComposerFile());
        if (!is_file($lockFile)) {
            return [];
        }
        $decoded = json_decode((string) file_get_contents($lockFile), true);
        return is_array($decoded) ? $decoded : [];
    }

    /** Composer's downloader, so the user's proxy and network config are honoured. */
    private function download(string $url): ?string
    {
        try {
            $downloader = new HttpDownloader($this->io, $this->composer->getConfig());
            return $downloader->get($url)->getBody();
        } catch (\Throwable) {
            return null;
        }
    }
}
