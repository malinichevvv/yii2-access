<?php

namespace malinichevvv\access\behaviors;

use Yii;
use yii\base\Behavior;
use yii\db\ActiveRecord;
use malinichevvv\access\AccessManager;

/**
 * UserAccessBehavior — attaches access-control methods to a User ActiveRecord model.
 *
 * Attach to your User model to call access checks directly on the model instance:
 *
 * ```php
 * // In User model:
 * public function behaviors(): array
 * {
 *     return [
 *         'access' => \malinichevvv\access\behaviors\UserAccessBehavior::class,
 *     ];
 * }
 *
 * // Usage:
 * $user = User::findOne($id);
 * $user->can('order.create');           // bool
 * $user->hasRole('admin');              // bool
 * $user->getPermissions();              // string[]
 * $user->getPermissionsDetailed();      // grouped array
 * $user->getPermissionsForUI();         // UI-ready array
 * $user->getRoles();                    // role records
 * $user->getEffectiveRoleIds();         // int[]
 * $user->assignRole($roleId);
 * $user->revokeRole($roleId);
 * ```
 *
 * @property ActiveRecord $owner
 */
class UserAccessBehavior extends Behavior
{
    /**
     * ID of the AccessManager application component.
     */
    public string $component = 'access';

    /**
     * Name of the primary key attribute on the owner model.
     */
    public string $primaryKey = 'id';

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private function am(): AccessManager
    {
        return Yii::$app->get($this->component);
    }

    private function userId(): int
    {
        return (int) $this->owner->getAttribute($this->primaryKey);
    }

    // -------------------------------------------------------------------------
    // Access checks
    // -------------------------------------------------------------------------

    /**
     * Checks whether the user holds a given permission.
     *
     * @param string     $permissionCode
     * @param array|null $params         Parameters for dynamic rules.
     */
    public function can(string $permissionCode, ?array $params = null): bool
    {
        return $this->am()->checkAccess($this->userId(), $permissionCode, $params);
    }

    /**
     * Checks whether the user holds at least one of the given roles (by code).
     *
     * @param string|string[] $roleCodes
     */
    public function hasRole(string|array $roleCodes): bool
    {
        return $this->am()->hasRole($this->userId(), $roleCodes);
    }

    /**
     * Bulk-checks a list of permission codes.
     *
     * @param string[] $codes
     * @return array<string, bool>
     */
    public function canAll(array $codes): array
    {
        return $this->am()->checkMultipleAccess($this->userId(), $codes);
    }

    // -------------------------------------------------------------------------
    // Permission queries
    // -------------------------------------------------------------------------

    /**
     * Returns a flat list of all permission codes available to the user.
     *
     * @return string[]
     */
    public function getPermissions(): array
    {
        return $this->am()->getUserPermissions($this->userId());
    }

    /**
     * Returns permissions grouped by module with inheritance metadata.
     */
    public function getPermissionsDetailed(): array
    {
        return $this->am()->getUserPermissionsDetailed($this->userId());
    }

    /**
     * Returns a UI-ready permission tree.
     *
     * @return array{direct_permissions: array, inherited_permissions: array, summary: array}
     */
    public function getPermissionsForUI(): array
    {
        return $this->am()->getPermissionsForUI($this->userId());
    }

    /**
     * Returns permissions with direct/inherited split and role sources.
     *
     * @param bool $groupByRole
     */
    public function getPermissionsWithSources(bool $groupByRole = false): array
    {
        return $this->am()->getUserPermissionsWithSources($this->userId(), $groupByRole);
    }

    // -------------------------------------------------------------------------
    // Role queries
    // -------------------------------------------------------------------------

    /**
     * Returns all role records for the user (respects $withInheritance).
     *
     * @param bool $withInheritance Include ancestor roles.
     */
    public function getRoles(bool $withInheritance = true): array
    {
        return $this->am()->getUserRolesInfo($this->userId(), $withInheritance);
    }

    /**
     * Returns effective role IDs (direct + inherited ancestors).
     *
     * @return int[]
     */
    public function getEffectiveRoleIds(): array
    {
        return $this->am()->getEffectiveRoles($this->userId());
    }

    /**
     * Returns directly assigned role IDs (no inheritance).
     *
     * @return int[]
     */
    public function getDirectRoleIds(): array
    {
        return $this->am()->getDirectRoles($this->userId());
    }

    // -------------------------------------------------------------------------
    // Role mutations
    // -------------------------------------------------------------------------

    /**
     * Assigns a role to the user.
     *
     * @param int $roleId
     * @throws \Exception
     */
    public function assignRole(int $roleId): bool
    {
        return $this->am()->assignRole($this->userId(), $roleId);
    }

    /**
     * Revokes a role from the user.
     *
     * @param int $roleId
     * @throws \Exception
     */
    public function revokeRole(int $roleId): bool
    {
        return $this->am()->revokeRole($this->userId(), $roleId);
    }
}
