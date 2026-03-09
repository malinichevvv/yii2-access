<?php

namespace malinichevvv\access\events;

use yii\base\Event;

/**
 * AccessCheckEvent — fired during permission checks.
 *
 * ## EVENT_BEFORE_CHECK_ACCESS
 *
 * Allows a listener to **short-circuit** the entire check and supply a custom
 * result (e.g. super-admin bypass, maintenance-mode lockdown):
 *
 * ```php
 * Yii::$app->access->on(
 *     AccessManager::EVENT_BEFORE_CHECK_ACCESS,
 *     function (AccessCheckEvent $event) {
 *         // Grant everything to super-admins without hitting the DB
 *         if ($event->userId === 1) {
 *             $event->isHandled = true;
 *             $event->result    = true;
 *         }
 *     }
 * );
 * ```
 *
 * When `$isHandled` is `true`, `AccessManager::checkAccess()` returns `$result`
 * immediately without any further DB or cache queries.
 *
 * ## EVENT_AFTER_CHECK_ACCESS
 *
 * Carries the final boolean result. Useful for logging, rate-limiting, or
 * collecting access-check metrics.
 *
 * ```php
 * Yii::$app->access->on(
 *     AccessManager::EVENT_AFTER_CHECK_ACCESS,
 *     function (AccessCheckEvent $event) {
 *         if (!$event->result) {
 *             Yii::warning("Access denied: user={$event->userId} perm={$event->permissionCode}");
 *         }
 *     }
 * );
 * ```
 *
 * ## EVENT_ACCESS_DENIED
 *
 * Convenience event fired only when the check **fails**. Shorthand for
 * checking `$event->result === false` in `EVENT_AFTER_CHECK_ACCESS`.
 */
class AccessCheckEvent extends Event
{
    /**
     * ID of the user whose access is being checked.
     */
    public int $userId;

    /**
     * Permission code being evaluated (e.g. `'order.create'`).
     */
    public string $permissionCode;

    /**
     * Optional parameters forwarded to dynamic rule callbacks.
     *
     * @var array|null
     */
    public ?array $params = null;

    /**
     * Final boolean result of the access check.
     *
     * - For `EVENT_BEFORE_CHECK_ACCESS`: set this together with `$isHandled = true`
     *   to short-circuit the check with a custom result.
     * - For `EVENT_AFTER_CHECK_ACCESS` and `EVENT_ACCESS_DENIED`: read-only result.
     */
    public bool $result = false;

    /**
     * When set to `true` in a `EVENT_BEFORE_CHECK_ACCESS` listener,
     * the AccessManager skips all DB/cache queries and returns `$result` directly.
     *
     * This is the primary mechanism for super-admin bypass patterns.
     */
    public bool $isHandled = false;
}
