<?php

namespace malinichevvv\access;

use Exception;
use Yii;
use yii\base\Component;
use yii\caching\CacheInterface;
use yii\caching\TagDependency;
use yii\db\Connection;
use yii\db\Expression;
use yii\db\Query;
use malinichevvv\access\events\AccessCheckEvent;
use malinichevvv\access\events\PermissionEvent;
use malinichevvv\access\events\RoleEvent;

/**
 * AccessManager — a flexible RBAC component for Yii2.
 *
 * Provides role-based access control with:
 * - Hierarchical role inheritance (recursive CTE for MySQL 8+ / PostgreSQL, fallback for older MySQL)
 * - Permission groups for logical organisation
 * - Dynamic rules (callable-based contextual checks)
 * - Two-layer caching: request-scoped in-memory pool + configurable persistent cache (Redis, etc.)
 * - Tag-based cache invalidation
 * - Optional audit log
 * - Optional multi-tenant (company-scoped) roles
 *
 * ## Application configuration
 *
 * ```php
 * 'components' => [
 *     'access' => [
 *         'class' => \malinichevvv\access\AccessManager::class,
 *         // optional overrides:
 *         'db'             => 'db',
 *         'cache'          => 'cache',
 *         'enableCache'    => true,
 *         'enableAuditLog' => true,
 *         'multiTenant'    => false,
 *     ],
 * ],
 * ```
 *
 * ## Basic usage
 *
 * ```php
 * // Via component
 * Yii::$app->access->checkAccess($userId, 'order.create');
 *
 * // Via static facade
 * Am::checkAccess($userId, 'order.create');
 * ```
 */
class AccessManager extends Component
{
    // -------------------------------------------------------------------------
    // Cache tags
    // -------------------------------------------------------------------------

    public const CACHE_TAG_PERMISSIONS = 'access:permissions';
    public const CACHE_TAG_ROLES       = 'access:roles';

    // -------------------------------------------------------------------------
    // Cache TTL defaults (seconds) — kept as constants for reference / BC
    // -------------------------------------------------------------------------

    /** Default TTL for frequently changing data (user assignments). */
    public const CACHE_DURATION_SHORT     = 1800;   // 30 min
    /** Default TTL for user permission sets and role details. */
    public const CACHE_DURATION_MEDIUM    = 3600;   // 1 h
    /** Default TTL for role hierarchy and permission-to-role links. */
    public const CACHE_DURATION_LONG      = 7200;   // 2 h
    /** Default TTL for rarely changing data — dynamic rule metadata. */
    public const CACHE_DURATION_VERY_LONG = 86400;  // 24 h

    // -------------------------------------------------------------------------
    // Events — access checks
    // -------------------------------------------------------------------------

    /**
     * Fired **before** a permission check.
     * Event class: {@see AccessCheckEvent}
     *
     * Listeners may set `$event->isHandled = true` and `$event->result` to
     * short-circuit the check (e.g. super-admin bypass).
     */
    public const EVENT_BEFORE_CHECK_ACCESS = 'beforeCheckAccess';

    /**
     * Fired **after** a permission check with the final boolean result.
     * Event class: {@see AccessCheckEvent}
     */
    public const EVENT_AFTER_CHECK_ACCESS = 'afterCheckAccess';

    /**
     * Convenience event fired only when a permission check **fails**.
     * Event class: {@see AccessCheckEvent}
     */
    public const EVENT_ACCESS_DENIED = 'accessDenied';

    // -------------------------------------------------------------------------
    // Events — role assignment
    // -------------------------------------------------------------------------

    /** @see RoleEvent — before assigning a role to a user (cancellable). */
    public const EVENT_BEFORE_ASSIGN_ROLE = 'beforeAssignRole';
    /** @see RoleEvent — after a role was successfully assigned. */
    public const EVENT_AFTER_ASSIGN_ROLE  = 'afterAssignRole';

    /** @see RoleEvent — before revoking a role from a user (cancellable). */
    public const EVENT_BEFORE_REVOKE_ROLE = 'beforeRevokeRole';
    /** @see RoleEvent — after a role was successfully revoked. */
    public const EVENT_AFTER_REVOKE_ROLE  = 'afterRevokeRole';

    // -------------------------------------------------------------------------
    // Events — role CRUD
    // -------------------------------------------------------------------------

    /** @see RoleEvent — before creating a role (cancellable). */
    public const EVENT_BEFORE_CREATE_ROLE = 'beforeCreateRole';
    /** @see RoleEvent — after a role was created; `$event->createdRoleId` is set. */
    public const EVENT_AFTER_CREATE_ROLE  = 'afterCreateRole';

    /** @see RoleEvent — before updating a role (cancellable). */
    public const EVENT_BEFORE_UPDATE_ROLE = 'beforeUpdateRole';
    /** @see RoleEvent — after a role was updated. */
    public const EVENT_AFTER_UPDATE_ROLE  = 'afterUpdateRole';

    /** @see RoleEvent — before deleting a role (cancellable). */
    public const EVENT_BEFORE_DELETE_ROLE = 'beforeDeleteRole';
    /** @see RoleEvent — after a role was deleted. */
    public const EVENT_AFTER_DELETE_ROLE  = 'afterDeleteRole';

    // -------------------------------------------------------------------------
    // Events — role inheritance
    // -------------------------------------------------------------------------

    /** @see RoleEvent — before adding a parent→child inheritance link (cancellable). */
    public const EVENT_BEFORE_ADD_ROLE_INHERITANCE    = 'beforeAddRoleInheritance';
    /** @see RoleEvent — after an inheritance link was added. */
    public const EVENT_AFTER_ADD_ROLE_INHERITANCE     = 'afterAddRoleInheritance';

    /** @see RoleEvent — before removing an inheritance link (cancellable). */
    public const EVENT_BEFORE_REMOVE_ROLE_INHERITANCE = 'beforeRemoveRoleInheritance';
    /** @see RoleEvent — after an inheritance link was removed. */
    public const EVENT_AFTER_REMOVE_ROLE_INHERITANCE  = 'afterRemoveRoleInheritance';

    // -------------------------------------------------------------------------
    // Events — permission CRUD
    // -------------------------------------------------------------------------

    /** @see PermissionEvent — before creating a permission (cancellable). */
    public const EVENT_BEFORE_CREATE_PERMISSION = 'beforeCreatePermission';
    /** @see PermissionEvent — after a permission was created; `$event->createdPermissionId` is set. */
    public const EVENT_AFTER_CREATE_PERMISSION  = 'afterCreatePermission';

    /** @see PermissionEvent — before updating a permission (cancellable). */
    public const EVENT_BEFORE_UPDATE_PERMISSION = 'beforeUpdatePermission';
    /** @see PermissionEvent — after a permission was updated. */
    public const EVENT_AFTER_UPDATE_PERMISSION  = 'afterUpdatePermission';

    /** @see PermissionEvent — before deleting a permission (cancellable). */
    public const EVENT_BEFORE_DELETE_PERMISSION = 'beforeDeletePermission';
    /** @see PermissionEvent — after a permission was deleted. */
    public const EVENT_AFTER_DELETE_PERMISSION  = 'afterDeletePermission';

    // -------------------------------------------------------------------------
    // Events — role-permission linking
    // -------------------------------------------------------------------------

    /** @see PermissionEvent — before adding a permission to a role (cancellable). */
    public const EVENT_BEFORE_ADD_PERMISSION_TO_ROLE    = 'beforeAddPermissionToRole';
    /** @see PermissionEvent — after a permission was added to a role. */
    public const EVENT_AFTER_ADD_PERMISSION_TO_ROLE     = 'afterAddPermissionToRole';

    /** @see PermissionEvent — before removing a permission from a role (cancellable). */
    public const EVENT_BEFORE_REMOVE_PERMISSION_FROM_ROLE = 'beforeRemovePermissionFromRole';
    /** @see PermissionEvent — after a permission was removed from a role. */
    public const EVENT_AFTER_REMOVE_PERMISSION_FROM_ROLE  = 'afterRemovePermissionFromRole';

    // -------------------------------------------------------------------------
    // Configuration properties
    // -------------------------------------------------------------------------

    /**
     * ID of the DB application component.
     */
    public string $db = 'db';

    /**
     * Cache TTL for frequently changing data: user role assignments.
     * Corresponds to {@see CACHE_DURATION_SHORT}.
     *
     * ```php
     * 'access' => [
     *     'class'                => AccessManager::class,
     *     'cacheDurationShort'   => 900,  // 15 min
     *     'cacheDurationMedium'  => 1800,
     *     'cacheDurationLong'    => 3600,
     *     'cacheDurationVeryLong'=> 86400,
     * ],
     * ```
     */
    public int $cacheDurationShort    = self::CACHE_DURATION_SHORT;

    /**
     * Cache TTL for user permission sets and role record details.
     * Corresponds to {@see CACHE_DURATION_MEDIUM}.
     */
    public int $cacheDurationMedium   = self::CACHE_DURATION_MEDIUM;

    /**
     * Cache TTL for role hierarchy (parent/child) and permission-to-role links.
     * Corresponds to {@see CACHE_DURATION_LONG}.
     */
    public int $cacheDurationLong     = self::CACHE_DURATION_LONG;

    /**
     * Cache TTL for rarely changing data: dynamic rule metadata, module groups.
     * Corresponds to {@see CACHE_DURATION_VERY_LONG}.
     */
    public int $cacheDurationVeryLong = self::CACHE_DURATION_VERY_LONG;

    /**
     * ID of the cache application component.
     * Set to `false` to disable caching entirely.
     */
    public string|false $cache = 'cache';

    /**
     * Whether to enable persistent caching.
     * When `false` only the per-request in-memory pool is used.
     */
    public bool $enableCache = true;

    /**
     * Whether to write an audit record for every access-changing operation
     * (role assign/revoke, permission create/delete, etc.).
     */
    public bool $enableAuditLog = true;

    /**
     * Enable multi-tenant mode.
     * When `true`, roles are scoped to a `company_id` column
     * and methods that manage roles require a `$companyId` argument.
     */
    public bool $multiTenant = false;

    // -------------------------------------------------------------------------
    // Per-request in-memory cache
    // -------------------------------------------------------------------------

    /** @var array<string, bool> */
    private array $requestCache = [];

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    protected function getDb(): Connection
    {
        return Yii::$app->get($this->db);
    }

    protected function getCache(): ?CacheInterface
    {
        if (!$this->enableCache || $this->cache === false) {
            return null;
        }
        return Yii::$app->get($this->cache);
    }

    /**
     * Wraps `$callback` with persistent cache when caching is enabled;
     * returns the callback result directly otherwise.
     */
    private function cached(string $key, callable $callback, int $duration, ?TagDependency $dep = null): mixed
    {
        $cache = $this->getCache();
        if ($cache === null) {
            return $callback();
        }
        return $cache->getOrSet($key, $callback, $duration, $dep);
    }

    // =========================================================================
    // ACCESS CHECKS
    // =========================================================================

    /**
     * Checks whether a user has a given permission, optionally evaluating dynamic rules.
     *
     * Results without dynamic params are stored in the per-request pool so that
     * repeated calls within the same HTTP request cost no extra DB or cache round-trips.
     *
     * @param int         $userId         User ID.
     * @param string      $permissionCode Permission code string (e.g. `'order.create'`).
     * @param array|null  $params         Extra parameters forwarded to a dynamic rule callback.
     * @return bool
     */
    public function checkAccess(int $userId, string $permissionCode, ?array $params = null): bool
    {
        // --- EVENT_BEFORE_CHECK_ACCESS ---
        $beforeEvent = new AccessCheckEvent([
            'userId'         => $userId,
            'permissionCode' => $permissionCode,
            'params'         => $params,
        ]);
        $this->trigger(self::EVENT_BEFORE_CHECK_ACCESS, $beforeEvent);

        // A listener may short-circuit the whole check.
        if ($beforeEvent->isHandled) {
            $result = $beforeEvent->result;
            $this->fireAfterCheckEvent($userId, $permissionCode, $params, $result);
            return $result;
        }

        // --- Core check ---
        // The per-request pool caches ONLY the static (role/permission) decision.
        // Dynamic rules are contextual and must be re-evaluated on every call.
        $requestKey = "access:$userId:$permissionCode";

        if (isset($this->requestCache[$requestKey])) {
            $hasPermission = $this->requestCache[$requestKey];
        } else {
            $effectiveRoles = $this->getEffectiveRoles($userId);
            $hasPermission  = !empty($effectiveRoles)
                && $this->checkPermissionInRoles($effectiveRoles, $permissionCode);
            $this->requestCache[$requestKey] = $hasPermission;
        }

        // A denied static check can never be overridden by a dynamic rule:
        // dynamic rules only further restrict an already-granted permission.
        if (!$hasPermission) {
            $this->fireAfterCheckEvent($userId, $permissionCode, $params, false);
            return false;
        }

        $result = $this->checkDynamicRules($userId, $permissionCode, $params);

        $this->fireAfterCheckEvent($userId, $permissionCode, $params, $result);
        return $result;
    }

    /**
     * Fires EVENT_AFTER_CHECK_ACCESS and, when denied, EVENT_ACCESS_DENIED.
     */
    private function fireAfterCheckEvent(int $userId, string $permissionCode, ?array $params, bool $result): void
    {
        $event = new AccessCheckEvent([
            'userId'         => $userId,
            'permissionCode' => $permissionCode,
            'params'         => $params,
            'result'         => $result,
        ]);
        $this->trigger(self::EVENT_AFTER_CHECK_ACCESS, $event);

        if (!$result) {
            $this->trigger(self::EVENT_ACCESS_DENIED, $event);
        }
    }

    /**
     * Checks multiple permissions for a user.
     *
     * The static role/permission set is resolved with a single query; any
     * dynamic rule attached to a granted permission is then evaluated
     * (with `null` params) so the result stays consistent with
     * {@see checkAccess()} called without params.
     *
     * @param int      $userId          User ID.
     * @param string[] $permissionCodes List of permission codes.
     * @return array<string, bool>  Map of code => allowed.
     */
    public function checkMultipleAccess(int $userId, array $permissionCodes): array
    {
        $userPermissions = array_flip($this->getUserPermissions($userId));

        $result = [];
        foreach ($permissionCodes as $code) {
            $result[$code] = isset($userPermissions[$code])
                && $this->checkDynamicRules($userId, $code, null);
        }

        return $result;
    }

    /**
     * Alias for {@see checkAccess()} without dynamic-rule evaluation.
     */
    public function hasPermission(int $userId, string $permissionCode): bool
    {
        return $this->checkAccess($userId, $permissionCode);
    }

    /**
     * Checks whether a user has at least one of the given roles (by code).
     *
     * @param int             $userId    User ID.
     * @param string|string[] $roleCodes Role code or array of codes.
     */
    public function hasRole(int $userId, string|array $roleCodes): bool
    {
        $roleCodes    = (array) $roleCodes;
        $directRoleIds = $this->getDirectRoles($userId);

        if (empty($directRoleIds)) {
            return false;
        }

        return (new Query())
            ->from('{{%access_roles}}')
            ->where(['id' => $directRoleIds, 'code' => $roleCodes])
            ->exists($this->getDb());
    }

    // =========================================================================
    // ROLE RESOLUTION
    // =========================================================================

    /**
     * Returns all role IDs that are effective for the user
     * (direct roles **plus** every ancestor via inheritance).
     *
     * @param int $userId
     * @return int[]
     */
    public function getEffectiveRoles(int $userId): array
    {
        return $this->cached(
            "access:effective_roles:$userId",
            function () use ($userId) {
                $directRoles = (new Query())
                    ->select('role_id')
                    ->from('{{%access_user_roles}}')
                    ->where(['user_id' => $userId])
                    ->column($this->getDb());

                if (empty($directRoles)) {
                    return [];
                }

                $all = array_merge($directRoles, $this->getAllParentRoles($directRoles));
                return array_values(array_unique($all));
            },
            $this->cacheDurationMedium,
            new TagDependency(['tags' => [self::CACHE_TAG_ROLES, "access:user_$userId"]])
        );
    }

    /**
     * Returns the role IDs directly assigned to the user (no inheritance).
     *
     * @param int $userId
     * @return int[]
     */
    public function getDirectRoles(int $userId): array
    {
        return $this->cached(
            "access:direct_roles:$userId",
            fn () => (new Query())
                ->select('role_id')
                ->from('{{%access_user_roles}}')
                ->where(['user_id' => $userId])
                ->column($this->getDb()),
            $this->cacheDurationMedium,
            new TagDependency(['tags' => [self::CACHE_TAG_ROLES, "access:user_$userId"]])
        );
    }

    /**
     * Returns detailed role records for a user.
     *
     * @param int  $userId
     * @param bool $withInheritance Include ancestor roles.
     * @return array[]
     */
    public function getUserRolesInfo(int $userId, bool $withInheritance = true): array
    {
        $suffix = $withInheritance ? '1' : '0';
        return $this->cached(
            "access:user_roles_info:$userId:$suffix",
            function () use ($userId, $withInheritance) {
                $roleIds = $withInheritance
                    ? $this->getEffectiveRoles($userId)
                    : $this->getDirectRoles($userId);

                if (empty($roleIds)) {
                    return [];
                }

                return (new Query())
                    ->select(['id', 'name', 'code', 'description', 'is_system'])
                    ->from('{{%access_roles}}')
                    ->where(['id' => $roleIds])
                    ->all($this->getDb());
            },
            $this->cacheDurationMedium,
            new TagDependency(['tags' => [self::CACHE_TAG_ROLES, "access:user_$userId"]])
        );
    }

    // =========================================================================
    // PERMISSIONS
    // =========================================================================

    /**
     * Returns all permission codes available to the user (flat array).
     *
     * @param int $userId
     * @return string[]
     */
    public function getUserPermissions(int $userId): array
    {
        return $this->cached(
            "access:user_perms:$userId",
            function () use ($userId) {
                $effectiveRoles = $this->getEffectiveRoles($userId);

                if (empty($effectiveRoles)) {
                    return [];
                }

                return (new Query())
                    ->select('p.code')
                    ->distinct()
                    ->from('{{%access_role_permissions}} rp')
                    ->innerJoin('{{%access_permissions}} p', 'p.id = rp.permission_id')
                    ->where(['rp.role_id' => $effectiveRoles])
                    ->column($this->getDb());
            },
            $this->cacheDurationMedium,
            new TagDependency(['tags' => [self::CACHE_TAG_PERMISSIONS, "access:user_$userId"]])
        );
    }

    /**
     * Returns user permissions grouped by module, with inheritance metadata.
     * Suitable for rendering permission trees in admin UIs.
     *
     * @param int $userId
     * @return array[]
     */
    public function getUserPermissionsDetailed(int $userId): array
    {
        return $this->cached(
            "access:user_perms_detailed:$userId",
            function () use ($userId) {
                $effectiveRoles = $this->getEffectiveRoles($userId);
                if (empty($effectiveRoles)) {
                    return [];
                }

                $directRoles = $this->getDirectRoles($userId);

                $permissions = (new Query())
                    ->select([
                        'p.id', 'p.code', 'p.description',
                        'pg.name as group_name', 'pg.module',
                        'rp.role_id',
                        'r.name as role_name', 'r.code as role_code',
                    ])
                    ->from(['rp' => '{{%access_role_permissions}}'])
                    ->innerJoin('{{%access_permissions}} p',      'p.id = rp.permission_id')
                    ->innerJoin('{{%access_roles}} r',             'r.id = rp.role_id')
                    ->leftJoin('{{%access_permission_groups}} pg', 'pg.id = p.group_id')
                    ->where(['rp.role_id' => $effectiveRoles])
                    ->orderBy(['pg.module' => SORT_ASC, 'pg.name' => SORT_ASC, 'p.code' => SORT_ASC])
                    ->all($this->getDb());

                $grouped = [];
                foreach ($permissions as $perm) {
                    $code   = $perm['code'];
                    $roleId = (int) $perm['role_id'];

                    if (!isset($grouped[$code])) {
                        $grouped[$code] = [
                            'id'           => $perm['id'],
                            'code'         => $code,
                            'description'  => $perm['description'],
                            'group_name'   => $perm['group_name'],
                            'module'       => $perm['module'],
                            'sources'      => [],
                            'is_direct'    => false,
                            'is_inherited' => false,
                        ];
                    }

                    $isDirect = in_array($roleId, $directRoles);
                    $grouped[$code]['sources'][] = [
                        'role_id'   => $roleId,
                        'role_name' => $perm['role_name'],
                        'role_code' => $perm['role_code'],
                        'type'      => $isDirect ? 'direct' : 'inherited',
                    ];

                    if ($isDirect) {
                        $grouped[$code]['is_direct'] = true;
                    } else {
                        $grouped[$code]['is_inherited'] = true;
                    }
                }

                return array_values($grouped);
            },
            $this->cacheDurationMedium,
            new TagDependency(['tags' => [self::CACHE_TAG_PERMISSIONS, "access:user_$userId"]])
        );
    }

    /**
     * Returns user permissions split into `direct` and `inherited` buckets,
     * each keyed by permission code and carrying role-source metadata.
     *
     * @param int  $userId
     * @param bool $groupByRole When `true`, groups by role instead.
     * @return array
     */
    public function getUserPermissionsWithSources(int $userId, bool $groupByRole = false): array
    {
        $suffix = $groupByRole ? '1' : '0';
        return $this->cached(
            "access:user_perms_sources:$userId:$suffix",
            function () use ($userId, $groupByRole) {
                $effectiveRoles = $this->getEffectiveRoles($userId);
                $directRoles    = $this->getDirectRoles($userId);

                if (empty($effectiveRoles)) {
                    return $groupByRole ? [] : ['direct' => [], 'inherited' => []];
                }

                $rolesInfo = (new Query())
                    ->select(['id', 'name', 'code', 'description', 'is_system'])
                    ->from('{{%access_roles}}')
                    ->where(['id' => $effectiveRoles])
                    ->indexBy('id')
                    ->all($this->getDb());

                $permissions = (new Query())
                    ->select(['p.id', 'p.code', 'p.description', 'rp.role_id'])
                    ->from(['rp' => '{{%access_role_permissions}}'])
                    ->innerJoin('{{%access_permissions}} p', 'p.id = rp.permission_id')
                    ->where(['rp.role_id' => $effectiveRoles])
                    ->all($this->getDb());

                if ($groupByRole) {
                    $result = [];
                    foreach ($permissions as $perm) {
                        $roleId   = (int) $perm['role_id'];
                        $isDirect = in_array($roleId, $directRoles);

                        if (!isset($result[$roleId])) {
                            $result[$roleId] = [
                                'role'        => $rolesInfo[$roleId],
                                'type'        => $isDirect ? 'direct' : 'inherited',
                                'permissions' => [],
                            ];
                        }
                        $result[$roleId]['permissions'][] = [
                            'id'          => $perm['id'],
                            'code'        => $perm['code'],
                            'description' => $perm['description'],
                        ];
                    }

                    uasort($result, static function ($a, $b) {
                        if ($a['type'] === $b['type']) {
                            return strcmp($a['role']['name'], $b['role']['name']);
                        }
                        return $a['type'] === 'direct' ? -1 : 1;
                    });

                    return $result;
                }

                $result = ['direct' => [], 'inherited' => []];
                foreach ($permissions as $perm) {
                    $roleId   = (int) $perm['role_id'];
                    $isDirect = in_array($roleId, $directRoles);
                    $type     = $isDirect ? 'direct' : 'inherited';
                    $code     = $perm['code'];

                    if (!isset($result[$type][$code])) {
                        $result[$type][$code] = [
                            'permission' => ['id' => $perm['id'], 'code' => $code, 'description' => $perm['description']],
                            'sources'    => [],
                        ];
                    }
                    $result[$type][$code]['sources'][] = [
                        'role_id'   => $roleId,
                        'role_name' => $rolesInfo[$roleId]['name'] ?? "Role #$roleId",
                        'role_code' => $rolesInfo[$roleId]['code'] ?? '',
                    ];
                }

                return $result;
            },
            $this->cacheDurationMedium,
            new TagDependency(['tags' => [self::CACHE_TAG_PERMISSIONS, "access:user_$userId"]])
        );
    }

    /**
     * Returns a UI-ready permission map for a user.
     * Suitable for passing directly to a frontend component.
     *
     * @param int $userId
     * @return array{direct_permissions: array, inherited_permissions: array, summary: array}
     */
    public function getPermissionsForUI(int $userId): array
    {
        $permissions = $this->getUserPermissionsWithSources($userId);

        $result = [
            'direct_permissions'    => [],
            'inherited_permissions' => [],
            'summary'               => ['total' => 0, 'direct' => 0, 'inherited' => 0],
        ];

        foreach ($permissions['direct'] as $code => $data) {
            $result['direct_permissions'][] = [
                'code'        => $code,
                'description' => $data['permission']['description'],
                'sources'     => array_map(
                    static fn ($s) => ['role_name' => $s['role_name'], 'type' => 'direct'],
                    $data['sources']
                ),
            ];
            $result['summary']['direct']++;
            $result['summary']['total']++;
        }

        foreach ($permissions['inherited'] as $code => $data) {
            $result['inherited_permissions'][] = [
                'code'        => $code,
                'description' => $data['permission']['description'],
                'sources'     => array_map(
                    static fn ($s) => ['role_name' => $s['role_name'], 'type' => 'inherited'],
                    $data['sources']
                ),
            ];
            $result['summary']['inherited']++;
            $result['summary']['total']++;
        }

        return $result;
    }

    /**
     * Returns all permissions for a module.
     *
     * @param string $module Module name (matches `access_permission_groups.module`).
     * @return array[]
     */
    public function getModulePermissions(string $module): array
    {
        return $this->cached(
            "access:module_permissions:$module",
            fn () => (new Query())
                ->select(['p.id', 'p.code', 'p.description', 'pg.name as group_name'])
                ->from('{{%access_permissions}} p')
                ->leftJoin('{{%access_permission_groups}} pg', 'pg.id = p.group_id')
                ->where(['pg.module' => $module])
                ->orderBy(['pg.name' => SORT_ASC, 'p.code' => SORT_ASC])
                ->all($this->getDb()),
            $this->cacheDurationVeryLong,
            new TagDependency(['tags' => self::CACHE_TAG_PERMISSIONS])
        );
    }

    // =========================================================================
    // ROLE HIERARCHY
    // =========================================================================

    /**
     * Returns direct parent roles of `$roleId`.
     * Pass `$recursive = true` to get all ancestors.
     *
     * @param int  $roleId
     * @param bool $recursive
     * @return array[]
     */
    public function getParentRoles(int $roleId, bool $recursive = false): array
    {
        $suffix = $recursive ? '1' : '0';
        return $this->cached(
            "access:parent_roles:$roleId:$suffix",
            function () use ($roleId, $recursive) {
                if ($recursive) {
                    $parentIds = $this->getAllParentRoles([$roleId]);
                    if (empty($parentIds)) {
                        return [];
                    }
                    return (new Query())
                        ->select(['id', 'name', 'code', 'description'])
                        ->from('{{%access_roles}}')
                        ->where(['id' => $parentIds])
                        ->all($this->getDb());
                }

                return (new Query())
                    ->select(['parent.id', 'parent.name', 'parent.code', 'parent.description'])
                    ->from(['parent' => '{{%access_roles}}'])
                    ->innerJoin('{{%access_role_includes}} ri', 'ri.parent_role_id = parent.id')
                    ->where(['ri.child_role_id' => $roleId])
                    ->all($this->getDb());
            },
            $this->cacheDurationLong,
            new TagDependency(['tags' => self::CACHE_TAG_ROLES])
        );
    }

    /**
     * Returns direct child roles of `$roleId`.
     * Pass `$recursive = true` to get all descendants.
     *
     * @param int  $roleId
     * @param bool $recursive
     * @return array[]
     */
    public function getChildRoles(int $roleId, bool $recursive = false): array
    {
        $suffix = $recursive ? '1' : '0';
        return $this->cached(
            "access:child_roles:$roleId:$suffix",
            function () use ($roleId, $recursive) {
                if ($recursive) {
                    $childIds = $this->getAllChildRoles([$roleId]);
                    if (empty($childIds)) {
                        return [];
                    }
                    return (new Query())
                        ->select(['id', 'name', 'code', 'description'])
                        ->from('{{%access_roles}}')
                        ->where(['id' => $childIds])
                        ->all($this->getDb());
                }

                return (new Query())
                    ->select(['child.id', 'child.name', 'child.code', 'child.description'])
                    ->from(['child' => '{{%access_roles}}'])
                    ->innerJoin('{{%access_role_includes}} ri', 'ri.child_role_id = child.id')
                    ->where(['ri.parent_role_id' => $roleId])
                    ->all($this->getDb());
            },
            $this->cacheDurationLong,
            new TagDependency(['tags' => self::CACHE_TAG_ROLES])
        );
    }

    /**
     * Returns permissions assigned to a role, distinguishing direct from inherited ones.
     *
     * @param int $roleId
     * @return array[]
     */
    public function getRolePermissionsWithInheritance(int $roleId): array
    {
        return $this->cached(
            "access:role_perms_inheritance:$roleId",
            function () use ($roleId) {
                $db = $this->getDb();

                $directPerms = (new Query())
                    ->select(['p.id', 'p.code', 'p.description', 'pg.name as group_name', 'pg.module'])
                    ->from('{{%access_role_permissions}} rp')
                    ->innerJoin('{{%access_permissions}} p',      'p.id = rp.permission_id')
                    ->leftJoin('{{%access_permission_groups}} pg', 'pg.id = p.group_id')
                    ->where(['rp.role_id' => $roleId])
                    ->all($db);

                $parentIds = array_column($this->getParentRoles($roleId, true), 'id');

                $inheritedPerms = [];
                if (!empty($parentIds)) {
                    $inheritedPerms = (new Query())
                        ->select([
                            'p.id', 'p.code', 'p.description',
                            'pg.name as group_name', 'pg.module',
                            'r.id as source_role_id', 'r.name as source_role_name', 'r.code as source_role_code',
                        ])
                        ->from('{{%access_role_permissions}} rp')
                        ->innerJoin('{{%access_permissions}} p',      'p.id = rp.permission_id')
                        ->leftJoin('{{%access_permission_groups}} pg', 'pg.id = p.group_id')
                        ->innerJoin('{{%access_roles}} r',             'r.id = rp.role_id')
                        ->where(['rp.role_id' => $parentIds])
                        ->all($db);
                }

                $result = [];

                foreach ($directPerms as $perm) {
                    $result[$perm['id']] = [
                        'id' => $perm['id'], 'code' => $perm['code'],
                        'description' => $perm['description'],
                        'group_name'  => $perm['group_name'],
                        'module'      => $perm['module'],
                        'is_direct'   => true, 'is_inherited' => false,
                        'sources'     => [['role_id' => $roleId, 'role_name' => $this->getRoleName($roleId), 'type' => 'direct']],
                    ];
                }

                foreach ($inheritedPerms as $perm) {
                    $id = $perm['id'];
                    if (isset($result[$id])) {
                        $result[$id]['is_inherited'] = true;
                        $result[$id]['sources'][] = [
                            'role_id'   => $perm['source_role_id'],
                            'role_name' => $perm['source_role_name'],
                            'role_code' => $perm['source_role_code'],
                            'type'      => 'inherited',
                        ];
                    } else {
                        $result[$id] = [
                            'id' => $id, 'code' => $perm['code'],
                            'description' => $perm['description'],
                            'group_name'  => $perm['group_name'],
                            'module'      => $perm['module'],
                            'is_direct'   => false, 'is_inherited' => true,
                            'sources'     => [[
                                'role_id'   => $perm['source_role_id'],
                                'role_name' => $perm['source_role_name'],
                                'role_code' => $perm['source_role_code'],
                                'type'      => 'inherited',
                            ]],
                        ];
                    }
                }

                return array_values($result);
            },
            $this->cacheDurationMedium,
            new TagDependency(['tags' => [self::CACHE_TAG_PERMISSIONS, self::CACHE_TAG_ROLES]])
        );
    }

    /**
     * Validates that creating a parent→child inheritance would not introduce a cycle.
     *
     * @param int $parentId
     * @param int $childId
     * @return bool `false` if the link would create a cycle or is self-referential.
     */
    public function canInherit(int $parentId, int $childId): bool
    {
        if ($parentId === $childId) {
            return false;
        }

        return !in_array($parentId, $this->getAllChildRoles([$childId]));
    }

    // =========================================================================
    // MULTI-TENANT ROLE QUERIES
    // =========================================================================

    /**
     * Finds a role by company and code.
     * Only available when `$multiTenant = true`.
     *
     * @param int    $companyId
     * @param string $code
     * @return array|null
     */
    public function getRoleByCompanyWithCode(int $companyId, string $code): ?array
    {
        $row = $this->cached(
            "access:role_by_company:$companyId:$code",
            fn () => (new Query())
                ->from('{{%access_roles}}')
                ->where(['company_id' => $companyId, 'code' => $code])
                ->one($this->getDb()),
            $this->cacheDurationVeryLong,
            new TagDependency(['tags' => self::CACHE_TAG_ROLES])
        );

        return $row ?: null;
    }

    /**
     * Returns all roles for a company, sorted by system flag then name.
     * Only available when `$multiTenant = true`.
     *
     * @param int $companyId
     * @return array[]
     */
    public function getRolesByCompany(int $companyId): array
    {
        return $this->cached(
            "access:roles_by_company:$companyId",
            fn () => (new Query())
                ->from('{{%access_roles}}')
                ->where(['company_id' => $companyId])
                ->orderBy(['is_system' => SORT_DESC, 'name' => SORT_ASC])
                ->all($this->getDb()),
            $this->cacheDurationLong,
            new TagDependency(['tags' => self::CACHE_TAG_ROLES])
        );
    }

    // =========================================================================
    // ROLE MANAGEMENT
    // =========================================================================

    /**
     * Assigns a role to a user.
     *
     * @param int $userId
     * @param int $roleId
     * @return bool
     * @throws Exception
     */
    public function assignRole(int $userId, int $roleId): bool
    {
        $db = $this->getDb();

        $exists = (new Query())
            ->from('{{%access_user_roles}}')
            ->where(['user_id' => $userId, 'role_id' => $roleId])
            ->exists($db);

        if ($exists) {
            return true;
        }

        // --- EVENT_BEFORE_ASSIGN_ROLE ---
        $beforeEvent = new RoleEvent(['userId' => $userId, 'roleId' => $roleId]);
        $this->trigger(self::EVENT_BEFORE_ASSIGN_ROLE, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $tx = $db->beginTransaction();
        try {
            $db->createCommand()->insert('{{%access_user_roles}}', [
                'user_id'    => $userId,
                'role_id'    => $roleId,
                'created_at' => new Expression('NOW()'),
            ])->execute();

            $tx->commit();
            $this->invalidateUserCache($userId);
            $this->logAccessChange('role_assigned', $userId, $roleId);

            // --- EVENT_AFTER_ASSIGN_ROLE ---
            $this->trigger(self::EVENT_AFTER_ASSIGN_ROLE, new RoleEvent([
                'userId' => $userId,
                'roleId' => $roleId,
            ]));

            return true;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to assign role: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Revokes a role from a user.
     *
     * @param int $userId
     * @param int $roleId
     * @return bool `true` if a row was deleted.
     * @throws Exception
     */
    public function revokeRole(int $userId, int $roleId): bool
    {
        // --- EVENT_BEFORE_REVOKE_ROLE ---
        $beforeEvent = new RoleEvent(['userId' => $userId, 'roleId' => $roleId]);
        $this->trigger(self::EVENT_BEFORE_REVOKE_ROLE, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $deleted = $db->createCommand()
                ->delete('{{%access_user_roles}}', ['user_id' => $userId, 'role_id' => $roleId])
                ->execute();

            $tx->commit();

            if ($deleted > 0) {
                $this->invalidateUserCache($userId);
                $this->logAccessChange('role_revoked', $userId, $roleId);

                // --- EVENT_AFTER_REVOKE_ROLE ---
                $this->trigger(self::EVENT_AFTER_REVOKE_ROLE, new RoleEvent([
                    'userId' => $userId,
                    'roleId' => $roleId,
                ]));
            }

            return $deleted > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to revoke role: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Creates a new role.
     *
     * @param string   $name
     * @param string   $code        Unique machine-readable code.
     * @param string   $description
     * @param bool     $isSystem    System roles cannot be deleted.
     * @param bool     $isDefault   Assign to new users automatically.
     * @param int|null $companyId   Required when `$multiTenant = true`.
     * @return int New role ID.
     * @throws Exception
     */
    public function createRole(
        string $name,
        string $code,
        string $description = '',
        bool $isSystem = false,
        bool $isDefault = false,
        ?int $companyId = null
    ): int {
        // --- EVENT_BEFORE_CREATE_ROLE ---
        $beforeEvent = new RoleEvent([
            'payload' => compact('name', 'code', 'description', 'isSystem', 'isDefault', 'companyId'),
        ]);
        $this->trigger(self::EVENT_BEFORE_CREATE_ROLE, $beforeEvent);
        if (!$beforeEvent->isValid) {
            throw new Exception('Role creation was cancelled by an event listener.');
        }

        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $row = [
                'name'        => $name,
                'code'        => $code,
                'description' => $description,
                'is_default'  => $isDefault ? 1 : 0,
                'is_system'   => $isSystem ? 1 : 0,
                'created_at'  => new Expression('NOW()'),
                'updated_at'  => new Expression('NOW()'),
            ];

            if ($this->multiTenant && $companyId !== null) {
                $row['company_id'] = $companyId;
            }

            $currentUserId = $this->getCurrentUserId();
            if ($currentUserId !== null) {
                $row['created_by'] = $currentUserId;
                $row['updated_by'] = $currentUserId;
            }

            $db->createCommand()->insert('{{%access_roles}}', $row)->execute();
            $roleId = (int) $db->getLastInsertID();

            $tx->commit();
            $this->invalidateRolesCache();
            $this->logAccessChange('role_created', $roleId);

            // --- EVENT_AFTER_CREATE_ROLE ---
            $this->trigger(self::EVENT_AFTER_CREATE_ROLE, new RoleEvent([
                'roleId'        => $roleId,
                'createdRoleId' => $roleId,
                'payload'       => compact('name', 'code', 'description', 'isSystem', 'isDefault', 'companyId'),
            ]));

            return $roleId;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to create role: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Updates a role's attributes.
     *
     * @param int   $roleId
     * @param array $data Columns to update.
     * @return bool
     * @throws Exception
     */
    public function updateRole(int $roleId, array $data): bool
    {
        // --- EVENT_BEFORE_UPDATE_ROLE ---
        $beforeEvent = new RoleEvent(['roleId' => $roleId, 'payload' => $data]);
        $this->trigger(self::EVENT_BEFORE_UPDATE_ROLE, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            if (isset($data['is_system']) && !$data['is_system']) {
                $isSystem = (new Query())
                    ->select('is_system')
                    ->from('{{%access_roles}}')
                    ->where(['id' => $roleId])
                    ->scalar($db);

                if ($isSystem) {
                    throw new Exception(Yii::t('access', 'Cannot change system role status'));
                }
            }

            $data['updated_at'] = new Expression('NOW()');
            $currentUserId = $this->getCurrentUserId();
            if ($currentUserId !== null) {
                $data['updated_by'] = $currentUserId;
            }

            $updated = $db->createCommand()
                ->update('{{%access_roles}}', $data, ['id' => $roleId])
                ->execute();

            $tx->commit();
            if ($updated > 0) {
                $this->invalidateRolesCache();
                $this->logAccessChange('role_updated', $roleId);

                // --- EVENT_AFTER_UPDATE_ROLE ---
                $this->trigger(self::EVENT_AFTER_UPDATE_ROLE, new RoleEvent([
                    'roleId'  => $roleId,
                    'payload' => $data,
                ]));
            }

            return $updated > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to update role: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Deletes a role and all its user/permission/inheritance links.
     *
     * System roles (`is_system = 1`) cannot be deleted.
     *
     * @param int $roleId
     * @return bool
     * @throws Exception
     */
    public function deleteRole(int $roleId): bool
    {
        $db = $this->getDb();

        $isSystem = (new Query())
            ->select('is_system')
            ->from('{{%access_roles}}')
            ->where(['id' => $roleId])
            ->scalar($db);

        if ($isSystem) {
            throw new Exception(Yii::t('access', 'Cannot delete a system role'));
        }

        // --- EVENT_BEFORE_DELETE_ROLE ---
        $beforeEvent = new RoleEvent(['roleId' => $roleId]);
        $this->trigger(self::EVENT_BEFORE_DELETE_ROLE, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $tx = $db->beginTransaction();
        try {
            $db->createCommand()->delete('{{%access_user_roles}}',      ['role_id' => $roleId])->execute();
            $db->createCommand()->delete('{{%access_role_includes}}',   ['parent_role_id' => $roleId])->execute();
            $db->createCommand()->delete('{{%access_role_includes}}',   ['child_role_id'  => $roleId])->execute();
            $db->createCommand()->delete('{{%access_role_permissions}}', ['role_id' => $roleId])->execute();
            $deleted = $db->createCommand()->delete('{{%access_roles}}', ['id' => $roleId])->execute();

            $tx->commit();
            $this->invalidateRolesCache();
            $this->invalidatePermissionsCache();
            $this->logAccessChange('role_deleted', $roleId);

            // --- EVENT_AFTER_DELETE_ROLE ---
            $this->trigger(self::EVENT_AFTER_DELETE_ROLE, new RoleEvent(['roleId' => $roleId]));

            return $deleted > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to delete role: ' . $e->getMessage(), 0, $e);
        }
    }

    // =========================================================================
    // ROLE INHERITANCE MANAGEMENT
    // =========================================================================

    /**
     * Creates a parent→child inheritance link between two roles.
     *
     * @param int $parentId
     * @param int $childId
     * @return bool
     * @throws Exception
     */
    public function addRoleInheritance(int $parentId, int $childId): bool
    {
        if (!$this->canInherit($parentId, $childId)) {
            throw new Exception(Yii::t('access', 'Cannot create inheritance: circular dependency detected'));
        }

        $db = $this->getDb();

        $exists = (new Query())
            ->from('{{%access_role_includes}}')
            ->where(['parent_role_id' => $parentId, 'child_role_id' => $childId])
            ->exists($db);

        if ($exists) {
            return true;
        }

        // --- EVENT_BEFORE_ADD_ROLE_INHERITANCE ---
        $beforeEvent = new RoleEvent(['parentRoleId' => $parentId, 'childRoleId' => $childId]);
        $this->trigger(self::EVENT_BEFORE_ADD_ROLE_INHERITANCE, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $tx = $db->beginTransaction();
        try {
            $db->createCommand()->insert('{{%access_role_includes}}', [
                'parent_role_id' => $parentId,
                'child_role_id'  => $childId,
                'created_at'     => new Expression('NOW()'),
            ])->execute();

            $tx->commit();
            $this->invalidateRolesCache();
            $this->invalidateRolePermissionsCache($childId);
            $this->logAccessChange('role_inheritance_added', $parentId, $childId);

            // --- EVENT_AFTER_ADD_ROLE_INHERITANCE ---
            $this->trigger(self::EVENT_AFTER_ADD_ROLE_INHERITANCE, new RoleEvent([
                'parentRoleId' => $parentId,
                'childRoleId'  => $childId,
            ]));

            return true;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to add role inheritance: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Removes a parent→child inheritance link.
     *
     * @param int $parentId
     * @param int $childId
     * @return bool
     * @throws Exception
     */
    public function removeRoleInheritance(int $parentId, int $childId): bool
    {
        // --- EVENT_BEFORE_REMOVE_ROLE_INHERITANCE ---
        $beforeEvent = new RoleEvent(['parentRoleId' => $parentId, 'childRoleId' => $childId]);
        $this->trigger(self::EVENT_BEFORE_REMOVE_ROLE_INHERITANCE, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $deleted = $db->createCommand()
                ->delete('{{%access_role_includes}}', ['parent_role_id' => $parentId, 'child_role_id' => $childId])
                ->execute();

            $tx->commit();

            if ($deleted > 0) {
                $this->invalidateRolesCache();
                $this->invalidateRolePermissionsCache($childId);
                $this->logAccessChange('role_inheritance_removed', $parentId, $childId);

                // --- EVENT_AFTER_REMOVE_ROLE_INHERITANCE ---
                $this->trigger(self::EVENT_AFTER_REMOVE_ROLE_INHERITANCE, new RoleEvent([
                    'parentRoleId' => $parentId,
                    'childRoleId'  => $childId,
                ]));
            }

            return $deleted > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to remove role inheritance: ' . $e->getMessage(), 0, $e);
        }
    }

    // =========================================================================
    // PERMISSION MANAGEMENT
    // =========================================================================

    /**
     * Creates a new permission.
     *
     * @param string   $code
     * @param string   $description
     * @param int|null $groupId
     * @return int New permission ID.
     * @throws Exception
     */
    public function createPermission(string $code, string $description = '', ?int $groupId = null): int
    {
        // --- EVENT_BEFORE_CREATE_PERMISSION ---
        $beforeEvent = new PermissionEvent([
            'permissionCode' => $code,
            'payload'        => compact('code', 'description', 'groupId'),
        ]);
        $this->trigger(self::EVENT_BEFORE_CREATE_PERMISSION, $beforeEvent);
        if (!$beforeEvent->isValid) {
            throw new Exception('Permission creation was cancelled by an event listener.');
        }

        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $row = [
                'code'        => $code,
                'description' => $description,
                'created_at'  => new Expression('NOW()'),
            ];
            if ($groupId !== null) {
                $row['group_id'] = $groupId;
            }

            $db->createCommand()->insert('{{%access_permissions}}', $row)->execute();
            $id = (int) $db->getLastInsertID();

            $tx->commit();
            $this->invalidatePermissionsCache();
            $this->logAccessChange('permission_created', $id);

            // --- EVENT_AFTER_CREATE_PERMISSION ---
            $this->trigger(self::EVENT_AFTER_CREATE_PERMISSION, new PermissionEvent([
                'permissionId'        => $id,
                'createdPermissionId' => $id,
                'permissionCode'      => $code,
                'payload'             => compact('code', 'description', 'groupId'),
            ]));

            return $id;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to create permission: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Updates a permission record.
     *
     * @param int   $permissionId
     * @param array $data Columns to update.
     * @return bool
     * @throws Exception
     */
    public function updatePermission(int $permissionId, array $data): bool
    {
        // --- EVENT_BEFORE_UPDATE_PERMISSION ---
        $beforeEvent = new PermissionEvent(['permissionId' => $permissionId, 'payload' => $data]);
        $this->trigger(self::EVENT_BEFORE_UPDATE_PERMISSION, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $updated = $db->createCommand()
                ->update('{{%access_permissions}}', $data, ['id' => $permissionId])
                ->execute();

            $tx->commit();
            if ($updated > 0) {
                $this->invalidatePermissionsCache();
                $this->logAccessChange('permission_updated', $permissionId);

                // --- EVENT_AFTER_UPDATE_PERMISSION ---
                $this->trigger(self::EVENT_AFTER_UPDATE_PERMISSION, new PermissionEvent([
                    'permissionId' => $permissionId,
                    'payload'      => $data,
                ]));
            }

            return $updated > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to update permission: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Deletes a permission and all its role-links and dynamic rules.
     *
     * @param int $permissionId
     * @return bool
     * @throws Exception
     */
    public function deletePermission(int $permissionId): bool
    {
        // --- EVENT_BEFORE_DELETE_PERMISSION ---
        $beforeEvent = new PermissionEvent(['permissionId' => $permissionId]);
        $this->trigger(self::EVENT_BEFORE_DELETE_PERMISSION, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $db->createCommand()->delete('{{%access_role_permissions}}', ['permission_id' => $permissionId])->execute();
            $db->createCommand()->delete('{{%access_dynamic_rules}}',    ['permission_id' => $permissionId])->execute();
            $deleted = $db->createCommand()->delete('{{%access_permissions}}', ['id' => $permissionId])->execute();

            $tx->commit();
            $this->invalidatePermissionsCache();
            $this->logAccessChange('permission_deleted', $permissionId);

            // --- EVENT_AFTER_DELETE_PERMISSION ---
            $this->trigger(self::EVENT_AFTER_DELETE_PERMISSION, new PermissionEvent([
                'permissionId' => $permissionId,
            ]));

            return $deleted > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to delete permission: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Adds a permission to a role.
     *
     * @param int $roleId
     * @param int $permissionId
     * @return bool
     * @throws Exception
     */
    public function addPermissionToRole(int $roleId, int $permissionId): bool
    {
        $db = $this->getDb();

        $exists = (new Query())
            ->from('{{%access_role_permissions}}')
            ->where(['role_id' => $roleId, 'permission_id' => $permissionId])
            ->exists($db);

        if ($exists) {
            return true;
        }

        // --- EVENT_BEFORE_ADD_PERMISSION_TO_ROLE ---
        $beforeEvent = new PermissionEvent(['roleId' => $roleId, 'permissionId' => $permissionId]);
        $this->trigger(self::EVENT_BEFORE_ADD_PERMISSION_TO_ROLE, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $tx = $db->beginTransaction();
        try {
            $db->createCommand()->insert('{{%access_role_permissions}}', [
                'role_id'       => $roleId,
                'permission_id' => $permissionId,
                'created_at'    => new Expression('NOW()'),
            ])->execute();

            $tx->commit();
            $this->invalidatePermissionsCache();
            $this->invalidateRolePermissionsCache($roleId);
            $this->logAccessChange('permission_added_to_role', $roleId, $permissionId);

            // --- EVENT_AFTER_ADD_PERMISSION_TO_ROLE ---
            $this->trigger(self::EVENT_AFTER_ADD_PERMISSION_TO_ROLE, new PermissionEvent([
                'roleId'       => $roleId,
                'permissionId' => $permissionId,
            ]));

            return true;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to add permission to role: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Removes a permission from a role.
     *
     * @param int $roleId
     * @param int $permissionId
     * @return bool
     * @throws Exception
     */
    public function removePermissionFromRole(int $roleId, int $permissionId): bool
    {
        // --- EVENT_BEFORE_REMOVE_PERMISSION_FROM_ROLE ---
        $beforeEvent = new PermissionEvent(['roleId' => $roleId, 'permissionId' => $permissionId]);
        $this->trigger(self::EVENT_BEFORE_REMOVE_PERMISSION_FROM_ROLE, $beforeEvent);
        if (!$beforeEvent->isValid) {
            return false;
        }

        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $deleted = $db->createCommand()
                ->delete('{{%access_role_permissions}}', ['role_id' => $roleId, 'permission_id' => $permissionId])
                ->execute();

            $tx->commit();

            if ($deleted > 0) {
                $this->invalidatePermissionsCache();
                $this->invalidateRolePermissionsCache($roleId);
                $this->logAccessChange('permission_removed_from_role', $roleId, $permissionId);

                // --- EVENT_AFTER_REMOVE_PERMISSION_FROM_ROLE ---
                $this->trigger(self::EVENT_AFTER_REMOVE_PERMISSION_FROM_ROLE, new PermissionEvent([
                    'roleId'       => $roleId,
                    'permissionId' => $permissionId,
                ]));
            }

            return $deleted > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to remove permission from role: ' . $e->getMessage(), 0, $e);
        }
    }

    // =========================================================================
    // PERMISSION GROUPS
    // =========================================================================

    /**
     * Creates a permission group.
     *
     * @param string $name
     * @param string $module
     * @param string $description
     * @return int New group ID.
     * @throws Exception
     */
    public function createPermissionGroup(string $name, string $module, string $description = ''): int
    {
        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $db->createCommand()->insert('{{%access_permission_groups}}', [
                'name'        => $name,
                'module'      => $module,
                'description' => $description,
                'created_at'  => new Expression('NOW()'),
            ])->execute();

            $id = (int) $db->getLastInsertID();
            $tx->commit();
            $this->invalidatePermissionsCache();

            return $id;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to create permission group: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Updates a permission group.
     *
     * @param int   $groupId
     * @param array $data
     * @return bool
     * @throws Exception
     */
    public function updatePermissionGroup(int $groupId, array $data): bool
    {
        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $updated = $db->createCommand()
                ->update('{{%access_permission_groups}}', $data, ['id' => $groupId])
                ->execute();

            $tx->commit();
            if ($updated > 0) {
                $this->invalidatePermissionsCache();
            }

            return $updated > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to update permission group: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Deletes a permission group. Fails if the group still contains permissions.
     *
     * @param int $groupId
     * @return bool
     * @throws Exception
     */
    public function deletePermissionGroup(int $groupId): bool
    {
        $db = $this->getDb();

        $hasPermissions = (new Query())
            ->from('{{%access_permissions}}')
            ->where(['group_id' => $groupId])
            ->exists($db);

        if ($hasPermissions) {
            throw new Exception(Yii::t('access', 'Cannot delete a group that contains permissions'));
        }

        $tx = $db->beginTransaction();
        try {
            $deleted = $db->createCommand()
                ->delete('{{%access_permission_groups}}', ['id' => $groupId])
                ->execute();

            $tx->commit();
            if ($deleted > 0) {
                $this->invalidatePermissionsCache();
            }

            return $deleted > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to delete permission group: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Returns all permission groups for a module.
     *
     * @param string $module
     * @return array[]
     */
    public function getModulePermissionGroups(string $module): array
    {
        return $this->cached(
            "access:module_perm_groups:$module",
            fn () => (new Query())
                ->select(['id', 'name', 'description'])
                ->from('{{%access_permission_groups}}')
                ->where(['module' => $module])
                ->orderBy(['name' => SORT_ASC])
                ->all($this->getDb()),
            $this->cacheDurationVeryLong,
            new TagDependency(['tags' => self::CACHE_TAG_PERMISSIONS])
        );
    }

    // =========================================================================
    // DYNAMIC RULES
    // =========================================================================

    /**
     * Attaches or replaces a dynamic rule for a permission.
     *
     * The `$callback` string must be a fully-qualified callable
     * (e.g. `'MyApp\Access\Rules\OwnerRule::check'`) that will be stored
     * in the database and `call_user_func`'d at runtime.
     *
     * The callable signature must be: `fn(int $userId, ?array $params): bool`
     *
     * @param int    $permissionId
     * @param string $callback     Fully-qualified callable string.
     * @param string $description
     * @return bool
     * @throws Exception
     */
    public function addDynamicRule(int $permissionId, string $callback, string $description = ''): bool
    {
        if (!is_callable($callback)) {
            throw new Exception(Yii::t('access', 'The callback is not callable'));
        }

        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $exists = (new Query())
                ->from('{{%access_dynamic_rules}}')
                ->where(['permission_id' => $permissionId])
                ->exists($db);

            if ($exists) {
                $db->createCommand()->update('{{%access_dynamic_rules}}', [
                    'callback'    => $callback,
                    'description' => $description,
                    'updated_at'  => new Expression('NOW()'),
                ], ['permission_id' => $permissionId])->execute();
            } else {
                $db->createCommand()->insert('{{%access_dynamic_rules}}', [
                    'permission_id' => $permissionId,
                    'callback'      => $callback,
                    'description'   => $description,
                    'created_at'    => new Expression('NOW()'),
                    'updated_at'    => new Expression('NOW()'),
                ])->execute();
            }

            $tx->commit();
            $this->invalidatePermissionsCache();

            return true;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to add dynamic rule: ' . $e->getMessage(), 0, $e);
        }
    }

    /**
     * Removes the dynamic rule for a permission.
     *
     * @param int $permissionId
     * @return bool
     * @throws Exception
     */
    public function removeDynamicRule(int $permissionId): bool
    {
        $db = $this->getDb();
        $tx = $db->beginTransaction();
        try {
            $deleted = $db->createCommand()
                ->delete('{{%access_dynamic_rules}}', ['permission_id' => $permissionId])
                ->execute();

            $tx->commit();
            if ($deleted > 0) {
                $this->invalidatePermissionsCache();
            }

            return $deleted > 0;
        } catch (\Exception $e) {
            $tx->rollBack();
            throw new Exception('Failed to remove dynamic rule: ' . $e->getMessage(), 0, $e);
        }
    }

    // =========================================================================
    // ANALYTICS
    // =========================================================================

    /**
     * Compares permissions between two users and returns symmetric diff.
     *
     * @param int $userId1
     * @param int $userId2
     * @return array{only_user1: string[], only_user2: string[], common: string[], similarity_percent: float}
     */
    public function compareUsersAccess(int $userId1, int $userId2): array
    {
        $p1 = array_flip($this->getUserPermissions($userId1));
        $p2 = array_flip($this->getUserPermissions($userId2));

        $onlyU1  = array_keys(array_diff_key($p1, $p2));
        $onlyU2  = array_keys(array_diff_key($p2, $p1));
        $common  = array_keys(array_intersect_key($p1, $p2));
        $maxSize = max(count($p1), count($p2), 1);

        return [
            'only_user1'         => $onlyU1,
            'only_user2'         => $onlyU2,
            'common'             => $common,
            'similarity_percent' => count($common) / $maxSize * 100,
        ];
    }

    // =========================================================================
    // CACHE MANAGEMENT
    // =========================================================================

    /**
     * Clears the per-request in-memory cache.
     * Useful in tests or after batch mutations within one request.
     */
    public function clearRequestCache(): void
    {
        $this->requestCache = [];
    }

    // =========================================================================
    // PRIVATE — cache internals
    // =========================================================================

    private function invalidatePermissionsCache(): void
    {
        $cache = $this->getCache();
        if ($cache) {
            TagDependency::invalidate($cache, self::CACHE_TAG_PERMISSIONS);
        }
        $this->requestCache = [];
    }

    private function invalidateRolesCache(): void
    {
        $cache = $this->getCache();
        if ($cache) {
            TagDependency::invalidate($cache, self::CACHE_TAG_ROLES);
        }
        $this->requestCache = [];
    }

    private function invalidateUserCache(int $userId): void
    {
        $cache = $this->getCache();
        if ($cache) {
            TagDependency::invalidate($cache, "access:user_$userId");
        }
        foreach (array_keys($this->requestCache) as $key) {
            if (str_starts_with($key, "access:$userId:")) {
                unset($this->requestCache[$key]);
            }
        }
    }

    private function invalidateRolePermissionsCache(int $roleId): void
    {
        $cache = $this->getCache();
        if ($cache) {
            TagDependency::invalidate($cache, "access:role_perms_inheritance:$roleId");
        }
    }

    // =========================================================================
    // PRIVATE — DB helpers
    // =========================================================================

    private function checkPermissionInRoles(array $roleIds, string $permissionCode): bool
    {
        $key = 'access:perm_in_roles:' . md5(implode(',', $roleIds) . ':' . $permissionCode);

        return $this->cached(
            $key,
            fn () => (new Query())
                ->from('{{%access_role_permissions}} rp')
                ->innerJoin('{{%access_permissions}} p', 'p.id = rp.permission_id')
                ->where(['rp.role_id' => $roleIds, 'p.code' => $permissionCode])
                ->exists($this->getDb()),
            $this->cacheDurationLong,
            new TagDependency(['tags' => self::CACHE_TAG_PERMISSIONS])
        );
    }

    /**
     * Evaluates the dynamic rule attached to a permission, if any.
     * Returns `true` when no rule exists.
     */
    private function checkDynamicRules(int $userId, string $permissionCode, ?array $params = null): bool
    {
        $rule = $this->cached(
            "access:dynamic_rule_meta:$permissionCode",
            fn () => (new Query())
                ->from('{{%access_dynamic_rules}} dr')
                ->innerJoin('{{%access_permissions}} p', 'p.id = dr.permission_id')
                ->where(['p.code' => $permissionCode])
                ->one($this->getDb()),
            $this->cacheDurationVeryLong,
            new TagDependency(['tags' => self::CACHE_TAG_PERMISSIONS])
        );

        if ($rule && isset($rule['callback']) && is_callable($rule['callback'])) {
            return (bool) call_user_func($rule['callback'], $userId, $params);
        }

        return true;
    }

    private function getAllParentRoles(array $roleIds): array
    {
        $key = 'access:all_parent_roles:' . md5(implode(',', $roleIds));

        return $this->cached(
            $key,
            function () use ($roleIds) {
                $db = $this->getDb();

                if ($db->driverName === 'pgsql' ||
                    ($db->driverName === 'mysql' && version_compare($db->serverVersion, '8.0', '>='))) {

                    $ids = implode(',', array_map('intval', $roleIds));
                    $sql = "
                        WITH RECURSIVE role_hierarchy AS (
                            SELECT parent_role_id
                            FROM {{%access_role_includes}}
                            WHERE child_role_id IN ($ids)

                            UNION

                            SELECT ri.parent_role_id
                            FROM {{%access_role_includes}} ri
                            JOIN role_hierarchy rh ON ri.child_role_id = rh.parent_role_id
                        )
                        SELECT DISTINCT parent_role_id FROM role_hierarchy
                    ";

                    return (new Query())->createCommand($db)->setSql($sql)->queryColumn();
                }

                return $this->getParentRolesRecursive($roleIds);
            },
            $this->cacheDurationLong,
            new TagDependency(['tags' => self::CACHE_TAG_ROLES])
        );
    }

    private function getParentRolesRecursive(array $roleIds, array $collected = []): array
    {
        $parents = (new Query())
            ->select('parent_role_id')
            ->from('{{%access_role_includes}}')
            ->where(['child_role_id' => $roleIds])
            ->column($this->getDb());

        if (empty($parents)) {
            return $collected;
        }

        $newParents = array_diff($parents, $collected);
        if (empty($newParents)) {
            return $collected;
        }

        return $this->getParentRolesRecursive($newParents, array_merge($collected, $newParents));
    }

    private function getAllChildRoles(array $roleIds): array
    {
        $key = 'access:all_child_roles:' . md5(implode(',', $roleIds));

        return $this->cached(
            $key,
            function () use ($roleIds) {
                $db = $this->getDb();

                if ($db->driverName === 'pgsql' ||
                    ($db->driverName === 'mysql' && version_compare($db->serverVersion, '8.0', '>='))) {

                    $ids = implode(',', array_map('intval', $roleIds));
                    $sql = "
                        WITH RECURSIVE role_hierarchy AS (
                            SELECT child_role_id
                            FROM {{%access_role_includes}}
                            WHERE parent_role_id IN ($ids)

                            UNION

                            SELECT ri.child_role_id
                            FROM {{%access_role_includes}} ri
                            JOIN role_hierarchy rh ON ri.parent_role_id = rh.child_role_id
                        )
                        SELECT DISTINCT child_role_id FROM role_hierarchy
                    ";

                    return (new Query())->createCommand($db)->setSql($sql)->queryColumn();
                }

                return $this->getChildRolesRecursive($roleIds);
            },
            $this->cacheDurationLong,
            new TagDependency(['tags' => self::CACHE_TAG_ROLES])
        );
    }

    private function getChildRolesRecursive(array $roleIds, array $collected = []): array
    {
        $children = (new Query())
            ->select('child_role_id')
            ->from('{{%access_role_includes}}')
            ->where(['parent_role_id' => $roleIds])
            ->column($this->getDb());

        if (empty($children)) {
            return $collected;
        }

        $newChildren = array_diff($children, $collected);
        if (empty($newChildren)) {
            return $collected;
        }

        return $this->getChildRolesRecursive($newChildren, array_merge($collected, $newChildren));
    }

    /** @var array<int, string> Static per-request role name cache. */
    private array $roleNameCache = [];

    private function getRoleName(int $roleId): string
    {
        if (!isset($this->roleNameCache[$roleId])) {
            $this->roleNameCache[$roleId] = (string) ((new Query())
                ->select('name')
                ->from('{{%access_roles}}')
                ->where(['id' => $roleId])
                ->scalar($this->getDb()) ?: "Role #$roleId");
        }

        return $this->roleNameCache[$roleId];
    }

    /**
     * Returns the current authenticated user ID, or `null` when unavailable
     * (console environment, guest, or missing `user` component).
     */
    private function getCurrentUserId(): ?int
    {
        if (!Yii::$app->has('user')) {
            return null;
        }
        try {
            $user = Yii::$app->user;
            return $user->isGuest ? null : (int) $user->id;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Returns the current request IP, or `null` in console / CLI environments.
     */
    private function getRequestIp(): ?string
    {
        try {
            return Yii::$app->request->userIP ?? null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Returns the current request user-agent, or `null` in console / CLI environments.
     */
    private function getRequestUserAgent(): ?string
    {
        try {
            return Yii::$app->request->userAgent ?? null;
        } catch (\Throwable) {
            return null;
        }
    }

    private function logAccessChange(string $action, int $entityId, ?int $relatedId = null): void
    {
        if (!$this->enableAuditLog) {
            return;
        }

        try {
            $this->getDb()->createCommand()->insert('{{%access_audit_log}}', [
                'user_id'    => $this->getCurrentUserId(),
                'action'     => $action,
                'entity_id'  => $entityId,
                'related_id' => $relatedId,
                'ip_address' => $this->getRequestIp(),
                'user_agent' => $this->getRequestUserAgent(),
                'created_at' => new Expression('NOW()'),
            ])->execute();
        } catch (\Exception $e) {
            Yii::error('Failed to write access audit log: ' . $e->getMessage(), __CLASS__);
        }
    }
}
