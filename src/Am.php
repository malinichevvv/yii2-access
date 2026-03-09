<?php

namespace malinichevvv\access;

use Yii;

/**
 * Static facade for {@see AccessManager}.
 *
 * Proxies every call to the `access` application component so you can use
 * a concise static syntax anywhere in your codebase without sacrificing
 * the component's configurability or testability.
 *
 * ## Usage
 *
 * ```php
 * use malinichevvv\access\Am;
 *
 * // Check a permission
 * if (Am::checkAccess($userId, 'order.create')) { ... }
 *
 * // Bulk check
 * $map = Am::checkMultipleAccess($userId, ['order.create', 'order.delete']);
 *
 * // Manage roles
 * Am::assignRole($userId, $roleId);
 * Am::revokeRole($userId, $roleId);
 * ```
 *
 * All methods simply forward to `Yii::$app->access`.
 * Configure the underlying component in your application config:
 *
 * ```php
 * 'components' => [
 *     'access' => [
 *         'class'          => \malinichevvv\access\AccessManager::class,
 *         'enableAuditLog' => true,
 *         'multiTenant'    => false,
 *     ],
 * ],
 * ```
 */
final class Am
{
    /** Returns the configured AccessManager component. */
    public static function component(): AccessManager
    {
        return Yii::$app->get('access');
    }

    // -------------------------------------------------------------------------
    // Access checks
    // -------------------------------------------------------------------------

    public static function checkAccess(int $userId, string $permissionCode, ?array $params = null): bool
    {
        return static::component()->checkAccess($userId, $permissionCode, $params);
    }

    public static function checkMultipleAccess(int $userId, array $permissionCodes): array
    {
        return static::component()->checkMultipleAccess($userId, $permissionCodes);
    }

    public static function hasPermission(int $userId, string $permissionCode): bool
    {
        return static::component()->hasPermission($userId, $permissionCode);
    }

    public static function hasRole(int $userId, string|array $roleCodes): bool
    {
        return static::component()->hasRole($userId, $roleCodes);
    }

    // -------------------------------------------------------------------------
    // User queries
    // -------------------------------------------------------------------------

    public static function getEffectiveRoles(int $userId): array
    {
        return static::component()->getEffectiveRoles($userId);
    }

    public static function getDirectRoles(int $userId): array
    {
        return static::component()->getDirectRoles($userId);
    }

    public static function getUserRolesInfo(int $userId, bool $withInheritance = true): array
    {
        return static::component()->getUserRolesInfo($userId, $withInheritance);
    }

    public static function getUserPermissions(int $userId): array
    {
        return static::component()->getUserPermissions($userId);
    }

    public static function getUserPermissionsDetailed(int $userId): array
    {
        return static::component()->getUserPermissionsDetailed($userId);
    }

    public static function getUserPermissionsWithSources(int $userId, bool $groupByRole = false): array
    {
        return static::component()->getUserPermissionsWithSources($userId, $groupByRole);
    }

    public static function getPermissionsForUI(int $userId): array
    {
        return static::component()->getPermissionsForUI($userId);
    }

    // -------------------------------------------------------------------------
    // Role hierarchy
    // -------------------------------------------------------------------------

    public static function getParentRoles(int $roleId, bool $recursive = false): array
    {
        return static::component()->getParentRoles($roleId, $recursive);
    }

    public static function getChildRoles(int $roleId, bool $recursive = false): array
    {
        return static::component()->getChildRoles($roleId, $recursive);
    }

    public static function getRolePermissionsWithInheritance(int $roleId): array
    {
        return static::component()->getRolePermissionsWithInheritance($roleId);
    }

    public static function canInherit(int $parentId, int $childId): bool
    {
        return static::component()->canInherit($parentId, $childId);
    }

    // -------------------------------------------------------------------------
    // Multi-tenant
    // -------------------------------------------------------------------------

    public static function getRoleByCompanyWithCode(int $companyId, string $code): ?array
    {
        return static::component()->getRoleByCompanyWithCode($companyId, $code);
    }

    public static function getRolesByCompany(int $companyId): array
    {
        return static::component()->getRolesByCompany($companyId);
    }

    // -------------------------------------------------------------------------
    // Role management
    // -------------------------------------------------------------------------

    public static function assignRole(int $userId, int $roleId): bool
    {
        return static::component()->assignRole($userId, $roleId);
    }

    public static function revokeRole(int $userId, int $roleId): bool
    {
        return static::component()->revokeRole($userId, $roleId);
    }

    public static function createRole(
        string $name,
        string $code,
        string $description = '',
        bool $isSystem = false,
        bool $isDefault = false,
        ?int $companyId = null
    ): int {
        return static::component()->createRole($name, $code, $description, $isSystem, $isDefault, $companyId);
    }

    public static function updateRole(int $roleId, array $data): bool
    {
        return static::component()->updateRole($roleId, $data);
    }

    public static function deleteRole(int $roleId): bool
    {
        return static::component()->deleteRole($roleId);
    }

    public static function addRoleInheritance(int $parentId, int $childId): bool
    {
        return static::component()->addRoleInheritance($parentId, $childId);
    }

    public static function removeRoleInheritance(int $parentId, int $childId): bool
    {
        return static::component()->removeRoleInheritance($parentId, $childId);
    }

    // -------------------------------------------------------------------------
    // Permission management
    // -------------------------------------------------------------------------

    public static function createPermission(string $code, string $description = '', ?int $groupId = null): int
    {
        return static::component()->createPermission($code, $description, $groupId);
    }

    public static function updatePermission(int $permissionId, array $data): bool
    {
        return static::component()->updatePermission($permissionId, $data);
    }

    public static function deletePermission(int $permissionId): bool
    {
        return static::component()->deletePermission($permissionId);
    }

    public static function addPermissionToRole(int $roleId, int $permissionId): bool
    {
        return static::component()->addPermissionToRole($roleId, $permissionId);
    }

    public static function removePermissionFromRole(int $roleId, int $permissionId): bool
    {
        return static::component()->removePermissionFromRole($roleId, $permissionId);
    }

    public static function getModulePermissions(string $module): array
    {
        return static::component()->getModulePermissions($module);
    }

    // -------------------------------------------------------------------------
    // Permission groups
    // -------------------------------------------------------------------------

    public static function createPermissionGroup(string $name, string $module, string $description = ''): int
    {
        return static::component()->createPermissionGroup($name, $module, $description);
    }

    public static function updatePermissionGroup(int $groupId, array $data): bool
    {
        return static::component()->updatePermissionGroup($groupId, $data);
    }

    public static function deletePermissionGroup(int $groupId): bool
    {
        return static::component()->deletePermissionGroup($groupId);
    }

    public static function getModulePermissionGroups(string $module): array
    {
        return static::component()->getModulePermissionGroups($module);
    }

    // -------------------------------------------------------------------------
    // Dynamic rules
    // -------------------------------------------------------------------------

    public static function addDynamicRule(int $permissionId, string $callback, string $description = ''): bool
    {
        return static::component()->addDynamicRule($permissionId, $callback, $description);
    }

    public static function removeDynamicRule(int $permissionId): bool
    {
        return static::component()->removeDynamicRule($permissionId);
    }

    // -------------------------------------------------------------------------
    // Analytics
    // -------------------------------------------------------------------------

    public static function compareUsersAccess(int $userId1, int $userId2): array
    {
        return static::component()->compareUsersAccess($userId1, $userId2);
    }

    // -------------------------------------------------------------------------
    // Cache
    // -------------------------------------------------------------------------

    public static function clearRequestCache(): void
    {
        static::component()->clearRequestCache();
    }
}
