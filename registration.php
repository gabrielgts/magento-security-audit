<?php

declare(strict_types=1);

use Magento\Framework\Component\ComponentRegistrar;

// Discovery runs off composer's autoload.files, not the package "type" — which is
// why this package can be a composer-plugin and a Magento module at the same time.
ComponentRegistrar::register(
    ComponentRegistrar::MODULE,
    'Gtstudio_MagentoSecurityAudit',
    __DIR__
);
