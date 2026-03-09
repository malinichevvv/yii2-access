<?php

namespace malinichevvv\access\events;

use yii\base\Event;

/**
 * PermissionEvent — fired for permission and role-permission operations.
 *
 * Covers: create, update, delete permissions; add/remove permission to/from role.
 *
 * ## Cancellable before-events
 *
 * ```php
 * Yii::$app->access->on(
 *     AccessManager::EVENT_BEFORE_ADD_PERMISSION_TO_ROLE,
 *     function (PermissionEvent $event) {
 *         // Prevent assigning a sensitive permission without extra confirmation
 *         if (in_array($event->permissionCode, SENSITIVE_PERMISSIONS)) {
 *             $event->isValid = false;
 *             Yii::warning("Blocked attempt to assign {$event->permissionCode} to role {$event->roleId}");
 *         }
 *     }
 * );
 * ```
 *
 * ## After-events
 *
 * ```php
 * Yii::$app->access->on(
 *     AccessManager::EVENT_AFTER_CREATE_PERMISSION,
 *     function (PermissionEvent $event) {
 *         // Auto-add new permission to the 'superadmin' role
 *         Am::addPermissionToRole(SUPERADMIN_ROLE_ID, $event->createdPermissionId);
 *     }
 * );
 * ```
 */
class PermissionEvent extends Event
{
    /**
     * ID of the permission being created / updated / deleted / linked.
     */
    public ?int $permissionId = null;

    /**
     * Machine-readable code of the permission (e.g. `'order.create'`).
     * Available when the code is known at event-trigger time.
     */
    public ?string $permissionCode = null;

    /**
     * Role ID involved in an add/remove permission-to-role operation.
     */
    public ?int $roleId = null;

    /**
     * Payload array passed to create/update operations.
     *
     * @var array|null
     */
    public ?array $payload = null;

    /**
     * The new permission ID returned by a create operation.
     * Populated in `EVENT_AFTER_CREATE_PERMISSION`.
     */
    public ?int $createdPermissionId = null;

    /**
     * Whether the operation should proceed.
     *
     * Set to `false` inside a `EVENT_BEFORE_*` listener to cancel the operation.
     */
    public bool $isValid = true;
}
