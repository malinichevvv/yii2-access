<?php

declare(strict_types=1);

defined('YII_DEBUG') or define('YII_DEBUG', true);
defined('YII_ENV') or define('YII_ENV', 'test');

require_once dirname(__DIR__) . '/vendor/autoload.php';
require_once dirname(__DIR__) . '/vendor/yiisoft/yii2/Yii.php';

/**
 * Helper callables used as dynamic rule callbacks in tests.
 * Must accept (int $userId, ?array $params) — matching how AccessManager calls them.
 */
function access_test_rule_grant(int $userId, ?array $params): bool
{
    return true;
}

function access_test_rule_deny(int $userId, ?array $params): bool
{
    return false;
}
