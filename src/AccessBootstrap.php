<?php

namespace malinichevvv\access;

use Yii;
use yii\base\Application;
use yii\base\BootstrapInterface;
use yii\i18n\PhpMessageSource;

/**
 * Bootstraps the Access extension.
 *
 * Registers the `access` application component if not already configured,
 * and registers the i18n message source for translations.
 */
class AccessBootstrap implements BootstrapInterface
{
    public function bootstrap($app): void
    {
        // Register i18n message source
        if (!isset($app->i18n->translations['access']) && !isset($app->i18n->translations['access*'])) {
            $app->i18n->translations['access'] = [
                'class' => PhpMessageSource::class,
                'sourceLanguage' => 'en',
                'basePath' => __DIR__ . '/messages',
            ];
        }

        // Register default 'access' component if not configured by user
        if (!$app->has('access')) {
            $app->set('access', [
                'class' => AccessManager::class,
            ]);
        }
    }
}
