<?php

declare(strict_types=1);

namespace Gtstudio\MagentoSecurityAudit\Console;

use Gtstudio\MagentoSecurityAudit\Check\AdminUsers;
use Gtstudio\MagentoSecurityAudit\Check\ConfigInjection;
use Gtstudio\MagentoSecurityAudit\Check\CoreIntegrity;
use Gtstudio\MagentoSecurityAudit\Check\InjectedPayloads;
use Gtstudio\MagentoSecurityAudit\Check\MediaShells;
use Gtstudio\MagentoSecurityAudit\Check\PackageOrigins;
use Gtstudio\MagentoSecurityAudit\Check\PatchStatus;
use Gtstudio\MagentoSecurityAudit\Check\WebrootExposure;
use Gtstudio\MagentoSecurityAudit\Ecomscan\Detector;
use Gtstudio\MagentoSecurityAudit\Ecomscan\Scanner;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\App\ResourceConnection;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * @SuppressWarnings(PHPMD.CouplingBetweenObjects)
 */
class AuditCommand extends Command
{
    private const SEVERITY_ORDER = ['critical' => 0, 'warning' => 1, 'info' => 2];

    private ResourceConnection $resource;
    private DirectoryList $directoryList;

    public function __construct(
        ResourceConnection $resource,
        DirectoryList $directoryList,
        ?string $name = null
    ) {
        $this->resource      = $resource;
        $this->directoryList = $directoryList;
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:audit')
            ->setDescription('Audit this Magento install for missed security releases and signs of compromise')
            ->addOption('deep', null, InputOption::VALUE_NONE, 'Also scan vendor/magento for post-install modification (slow)')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Machine-readable output')
            ->addOption('skip-signatures', null, InputOption::VALUE_NONE, 'Do not invoke eComscan even if present')
            ->addOption('no-cve', null, InputOption::VALUE_NONE, 'Skip the NVD lookup');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $root     = $this->directoryList->getRoot();
        $varDir   = $this->directoryList->getPath(DirectoryList::VAR_DIR);
        $findings = [];

        // Offline / filesystem checks always run.
        $findings = array_merge(
            $findings,
            (new PatchStatus($root, $varDir, !$input->getOption('no-cve')))->run(),
            (new MediaShells($root))->run(),
            (new WebrootExposure($root))->run(),
            (new InjectedPayloads($root))->run(),
            (new PackageOrigins($root))->run()
        );

        // DB checks degrade to "skipped" rather than failing the command.
        try {
            $this->resource->getConnection()->getConnection();
            $findings = array_merge(
                $findings,
                (new ConfigInjection($this->resource))->run(),
                (new AdminUsers($this->resource))->run()
            );
        } catch (\Throwable $e) {
            $findings[] = [
                'severity' => 'info',
                'title'    => 'Database checks skipped — no database connection',
                'detail'   => $e->getMessage(),
            ];
        }

        if ($input->getOption('deep')) {
            $findings = array_merge($findings, (new CoreIntegrity($root))->run());
        }

        $findings = array_merge($findings, $this->signatures($input, $root));

        usort(
            $findings,
            static fn(array $a, array $b): int =>
                (self::SEVERITY_ORDER[$a['severity']] ?? 9) <=> (self::SEVERITY_ORDER[$b['severity']] ?? 9)
        );

        $input->getOption('json')
            ? $this->renderJson($output, $findings)
            : $this->renderText($output, $findings, $input->getOption('deep'));

        // Non-zero on critical findings. eComscan exits 0 even when it finds
        // malware, which quietly misleads any caller that trusts exit codes.
        foreach ($findings as $finding) {
            if ($finding['severity'] === 'critical') {
                return self::FAILURE;
            }
        }
        return self::SUCCESS;
    }

    private function signatures(InputInterface $input, string $root): array
    {
        if ($input->getOption('skip-signatures')) {
            return [];
        }

        $detector = new Detector($root);
        $binary   = $detector->detect();

        if ($binary === null) {
            // Silence here would read as a clean signature scan.
            return [[
                'severity' => 'info',
                'title'    => 'eComscan not installed — no signature scanning performed',
                'detail'   => $detector->installHint(),
            ]];
        }

        return (new Scanner($binary, $root))->run();
    }

    private function renderJson(OutputInterface $output, array $findings): void
    {
        $counts = array_count_values(array_column($findings, 'severity'));
        $output->writeln((string) json_encode([
            'summary'  => [
                'critical' => $counts['critical'] ?? 0,
                'warning'  => $counts['warning'] ?? 0,
                'info'     => $counts['info'] ?? 0,
            ],
            'findings' => $findings,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    }

    private function renderText(OutputInterface $output, array $findings, bool $deep): void
    {
        $label = [
            'critical' => '<error> CRITICAL </error>',
            'warning'  => '<comment> WARNING  </comment>',
            'info'     => '<info> INFO     </info>',
        ];

        $output->writeln('');
        foreach ($findings as $finding) {
            $output->writeln($label[$finding['severity']] . ' ' . $finding['title']);
            if (trim((string) $finding['detail']) !== '') {
                foreach (explode("\n", (string) $finding['detail']) as $line) {
                    $output->writeln('           ' . $line);
                }
            }
            $output->writeln('');
        }

        $counts = array_count_values(array_column($findings, 'severity'));
        $output->writeln(sprintf(
            '%d critical, %d warning, %d info',
            $counts['critical'] ?? 0,
            $counts['warning'] ?? 0,
            $counts['info'] ?? 0
        ));

        if (!$deep) {
            $output->writeln('<comment>Tip:</comment> add --deep to also check vendor/magento for post-install modification.');
        }
    }
}
