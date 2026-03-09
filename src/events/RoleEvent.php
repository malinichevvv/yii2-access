<?php

namespace malinichevvv\access\events;

use yii\base\Event;

/**
 * RoleEvent — fired for role and role-inheritance operations.
 *
 * Covers: create, update, delete, assign to user, revoke from user,
 * add/remove inheritance links.
 *
 * ## Cancellable before-events
 *
 * Any `EVENT_BEFORE_*` event can be cancelled by a listener:
 *
 * ```php
 * Yii::$app->access->on(
 *     AccessManager::EVENT_BEFORE_DELETE_ROLE,
 *     function (RoleEvent $event) {
 *         if ($event->roleId === MY_PROTECTED_ROLE_ID) {
 *             $event->isValid = false; // prevent deletion
 *         }
 *     }
 * );
 * ```
 *
 * ## After-events
 *
 * After-events carry the operation result and can be used for cache warming,
 * notifications, logging, etc.:
 *
 * ```php
 * Yii::$app->access->on(
 *     AccessManager::EVENT_AFTER_ASSIGN_ROLE,
 *     function (RoleEvent $event) {
 *         // Notify the user that their permissions changed
 *         Notification::send($event->userId, 'Your role has been updated.');
 *     }
 * );
 * ```
 */
class RoleEvent extends Event
{
    /**
     * ID of the role being created / updated / deleted / assigned / revoked.
     */
    public ?int $roleId = null;

    /**
     * ID of the user the role is being assigned to or revoked from.
     * Set only for `EVENT_*_ASSIGN_ROLE` and `EVENT_*_REVOKE_ROLE` events.
     */
    public ?int $userId = null;

    /**
     * Parent role ID in an inheritance operation.
     * Set only for `EVENT_*_ROLE_INHERITANCE` events.
     */
    public ?int $parentRoleId = null;

    /**
     * Child role ID in an inheritance operation.
     * Set only for `EVENT_*_ROLE_INHERITANCE` events.
     */
    public ?int $childRoleId = null;

    /**
     * Payload array passed to create/update operations.
     * Contains the attributes being written (`name`, `code`, `description`, etc.).
     *
     * @var array|null
     */
    public ?array $payload = null;

    /**
     * The new role ID returned by a create operation.
     * Populated in `EVENT_AFTER_CREATE_ROLE`.
     */
    public ?int $createdRoleId = null;

    /**
     * Whether the operation should proceed.
     *
     * Set to `false` inside a `EVENT_BEFORE_*` listener to cancel the operation.
     * The mutating method will return `false` (or throw no exception) when cancelled.
     */
    public bool $isValid = true;
}
