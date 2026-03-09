<?php

namespace malinichevvv\access\console;

use Yii;
use yii\caching\TagDependency;
use yii\console\Controller;
use yii\console\ExitCode;
use yii\db\Query;
use malinichevvv\access\AccessManager;

/**
 * Manages roles, permissions and cache for the yii2-access extension.
 *
 * Register in your console application config:
 *
 * ```php
 * // console/config/main.php
 * 'controllerMap' => [
 *     'access' => \malinichevvv\access\console\AccessController::class,
 * ],
 * ```
 *
 * Available commands:
 *
 * ```bash
 * php yii access/flush-cache                    # Invalidate all access cache tags
 * php yii access/list-roles                     # List all roles
 * php yii access/list-roles --company-id=5      # Roles for a specific company
 * php yii access/list-permissions               # List all permissions
 * php yii access/list-permissions --module=crm  # Permissions for a module
 * php yii access/check 42 order.create          # Check if user #42 has a permission
 * php yii access/user-roles 42                  # Show roles for user #42
 * php yii access/user-permissions 42            # Show permissions for user #42
 * ```
 */
class AccessController extends Controller
{
    public $defaultAction = 'help';

    /**
     * ID of the AccessManager application component.
     */
    public string $component = 'access';

    // -------------------------------------------------------------------------
    // Commands
    // -------------------------------------------------------------------------

    /**
     * Shows this help message.
     */
    public function actionHelp(): int
    {
        $this->stdout("\n");
        $this->stdout("yii2-access — available commands:\n", \yii\helpers\Console::BOLD);
        $this->stdout("\n");

        $commands = [
            'access/flush-cache'                       => 'Invalidate all access cache tags',
            'access/list-roles [--company-id=N]'       => 'List roles (optionally scoped to company)',
            'access/list-permissions [--module=name]'  => 'List permissions (optionally by module)',
            'access/check <userId> <permission>'       => 'Check if a user has a permission',
            'access/user-roles <userId>'               => 'Show a user\'s roles (direct + inherited)',
            'access/user-permissions <userId>'         => 'Show all permissions available to a user',
        ];

        foreach ($commands as $cmd => $desc) {
            $this->stdout("  php yii $cmd\n", \yii\helpers\Console::FG_GREEN);
            $this->stdout("      $desc\n");
        }

        $this->stdout("\n");
        return ExitCode::OK;
    }

    /**
     * Invalidates all access-related cache tags.
     *
     * Clears both the `access:permissions` and `access:roles` cache tags,
     * forcing fresh data to be loaded from the database on next request.
     *
     * ```bash
     * php yii access/flush-cache
     * ```
     */
    public function actionFlushCache(): int
    {
        $cache = Yii::$app->get('cache', false);

        if (!$cache) {
            $this->stderr("Cache component is not configured.\n", \yii\helpers\Console::FG_RED);
            return ExitCode::UNAVAILABLE;
        }

        TagDependency::invalidate($cache, AccessManager::CACHE_TAG_PERMISSIONS);
        TagDependency::invalidate($cache, AccessManager::CACHE_TAG_ROLES);

        $this->am()->clearRequestCache();

        $this->stdout("Access cache flushed successfully.\n", \yii\helpers\Console::FG_GREEN);
        return ExitCode::OK;
    }

    /**
     * Lists all roles, optionally filtered by company.
     *
     * ```bash
     * php yii access/list-roles
     * php yii access/list-roles --company-id=5
     * ```
     *
     * @param int|null $companyId Filter by company ID (multi-tenant mode).
     */
    public function actionListRoles(?int $companyId = null): int
    {
        $query = (new Query())
            ->select(['id', 'name', 'code', 'is_system', 'is_default', 'company_id'])
            ->from('{{%access_roles}}')
            ->orderBy(['is_system' => SORT_DESC, 'name' => SORT_ASC]);

        if ($companyId !== null) {
            $query->where(['company_id' => $companyId]);
        }

        $roles = $query->all(Yii::$app->db);

        if (empty($roles)) {
            $this->stdout("No roles found.\n", \yii\helpers\Console::FG_YELLOW);
            return ExitCode::OK;
        }

        $this->stdout("\n");
        $this->stdout(
            sprintf("%-6s %-30s %-25s %-8s %-8s %-12s\n", 'ID', 'Name', 'Code', 'System', 'Default', 'Company'),
            \yii\helpers\Console::BOLD
        );
        $this->stdout(str_repeat('-', 95) . "\n");

        foreach ($roles as $role) {
            $isSystem  = $role['is_system']  ? $this->color('yes', \yii\helpers\Console::FG_YELLOW) : 'no';
            $isDefault = $role['is_default'] ? $this->color('yes', \yii\helpers\Console::FG_CYAN)   : 'no';
            $company   = $role['company_id'] ?? '—';

            $this->stdout(sprintf(
                "%-6s %-30s %-25s %-8s %-8s %-12s\n",
                $role['id'],
                mb_strimwidth($role['name'], 0, 29, '…'),
                mb_strimwidth($role['code'], 0, 24, '…'),
                $isSystem,
                $isDefault,
                $company
            ));
        }

        $this->stdout("\nTotal: " . count($roles) . " role(s)\n\n");
        return ExitCode::OK;
    }

    /**
     * Lists all permissions, optionally filtered by module.
     *
     * ```bash
     * php yii access/list-permissions
     * php yii access/list-permissions --module=warehouse
     * ```
     *
     * @param string|null $module Filter by module name.
     */
    public function actionListPermissions(?string $module = null): int
    {
        $query = (new Query())
            ->select(['p.id', 'p.code', 'p.description', 'pg.module', 'pg.name as group_name'])
            ->from('{{%access_permissions}} p')
            ->leftJoin('{{%access_permission_groups}} pg', 'pg.id = p.group_id')
            ->orderBy(['pg.module' => SORT_ASC, 'pg.name' => SORT_ASC, 'p.code' => SORT_ASC]);

        if ($module !== null) {
            $query->where(['pg.module' => $module]);
        }

        $permissions = $query->all(Yii::$app->db);

        if (empty($permissions)) {
            $this->stdout("No permissions found.\n", \yii\helpers\Console::FG_YELLOW);
            return ExitCode::OK;
        }

        $this->stdout("\n");
        $this->stdout(
            sprintf("%-6s %-35s %-20s %-20s\n", 'ID', 'Code', 'Module', 'Group'),
            \yii\helpers\Console::BOLD
        );
        $this->stdout(str_repeat('-', 85) . "\n");

        $currentModule = null;
        foreach ($permissions as $perm) {
            if ($perm['module'] !== $currentModule) {
                $currentModule = $perm['module'];
                $this->stdout("\n[" . ($currentModule ?? 'ungrouped') . "]\n", \yii\helpers\Console::FG_CYAN);
            }

            $this->stdout(sprintf(
                "  %-6s %-35s %-20s\n",
                $perm['id'],
                mb_strimwidth($perm['code'], 0, 34, '…'),
                mb_strimwidth($perm['group_name'] ?? '—', 0, 19, '…')
            ));
        }

        $this->stdout("\nTotal: " . count($permissions) . " permission(s)\n\n");
        return ExitCode::OK;
    }

    /**
     * Checks whether a user has a specific permission.
     *
     * ```bash
     * php yii access/check 42 order.create
     * ```
     *
     * @param int    $userId         User ID to check.
     * @param string $permissionCode Permission code to evaluate.
     */
    public function actionCheck(int $userId, string $permissionCode): int
    {
        $result = $this->am()->checkAccess($userId, $permissionCode);

        if ($result) {
            $this->stdout("✓ User #$userId HAS permission '$permissionCode'\n", \yii\helpers\Console::FG_GREEN);
        } else {
            $this->stdout("✗ User #$userId does NOT have permission '$permissionCode'\n", \yii\helpers\Console::FG_RED);
        }

        return ExitCode::OK;
    }

    /**
     * Shows all roles assigned to a user (direct and via inheritance).
     *
     * ```bash
     * php yii access/user-roles 42
     * ```
     *
     * @param int $userId User ID.
     */
    public function actionUserRoles(int $userId): int
    {
        $directIds    = $this->am()->getDirectRoles($userId);
        $effectiveIds = $this->am()->getEffectiveRoles($userId);
        $inheritedIds = array_diff($effectiveIds, $directIds);

        $allRoles = (new Query())
            ->select(['id', 'name', 'code'])
            ->from('{{%access_roles}}')
            ->where(['id' => $effectiveIds])
            ->indexBy('id')
            ->all(Yii::$app->db);

        if (empty($allRoles)) {
            $this->stdout("User #$userId has no roles.\n", \yii\helpers\Console::FG_YELLOW);
            return ExitCode::OK;
        }

        $this->stdout("\nRoles for user #$userId:\n", \yii\helpers\Console::BOLD);
        $this->stdout(str_repeat('-', 60) . "\n");

        $this->stdout("Direct roles:\n", \yii\helpers\Console::FG_GREEN);
        foreach ($directIds as $id) {
            if (isset($allRoles[$id])) {
                $this->stdout("  [{$allRoles[$id]['code']}] {$allRoles[$id]['name']}\n");
            }
        }

        if (!empty($inheritedIds)) {
            $this->stdout("\nInherited roles:\n", \yii\helpers\Console::FG_CYAN);
            foreach ($inheritedIds as $id) {
                if (isset($allRoles[$id])) {
                    $this->stdout("  [{$allRoles[$id]['code']}] {$allRoles[$id]['name']}\n");
                }
            }
        }

        $this->stdout(
            "\nTotal: " . count($directIds) . " direct, " . count($inheritedIds) . " inherited\n\n"
        );

        return ExitCode::OK;
    }

    /**
     * Shows all permissions available to a user (direct and inherited).
     *
     * ```bash
     * php yii access/user-permissions 42
     * ```
     *
     * @param int $userId User ID.
     */
    public function actionUserPermissions(int $userId): int
    {
        $permissions = $this->am()->getUserPermissionsWithSources($userId);

        $direct    = $permissions['direct']    ?? [];
        $inherited = $permissions['inherited'] ?? [];

        if (empty($direct) && empty($inherited)) {
            $this->stdout("User #$userId has no permissions.\n", \yii\helpers\Console::FG_YELLOW);
            return ExitCode::OK;
        }

        $this->stdout("\nPermissions for user #$userId:\n", \yii\helpers\Console::BOLD);

        if (!empty($direct)) {
            $this->stdout("\nDirect (" . count($direct) . "):\n", \yii\helpers\Console::FG_GREEN);
            foreach ($direct as $code => $data) {
                $roles = implode(', ', array_column($data['sources'], 'role_name'));
                $this->stdout("  $code");
                $this->stdout("  ← $roles\n", \yii\helpers\Console::FG_GREY);
            }
        }

        if (!empty($inherited)) {
            $this->stdout("\nInherited (" . count($inherited) . "):\n", \yii\helpers\Console::FG_CYAN);
            foreach ($inherited as $code => $data) {
                $roles = implode(', ', array_column($data['sources'], 'role_name'));
                $this->stdout("  $code");
                $this->stdout("  ← $roles\n", \yii\helpers\Console::FG_GREY);
            }
        }

        $total = count($direct) + count($inherited);
        $this->stdout("\nTotal: $total permission(s)\n\n");

        return ExitCode::OK;
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private function am(): AccessManager
    {
        return Yii::$app->get($this->component);
    }

    private function color(string $text, int $color): string
    {
        return \yii\helpers\Console::ansiFormat($text, [$color]);
    }
}
